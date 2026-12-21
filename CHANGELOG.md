Warning: truncated output (original token count: 294271)
... 128506 bytes omitted ...

<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Changelog

All notable changes to RS-Key are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and **releases** are
versioned with [SemVer](https://semver.org/).

Two other version numbers live in the firmware and are deliberately **not** this
tag: the USB `bcdDevice` build counter (bumped on every behavior change), and
`FW_VERSION` — the YubiKey-compatibility version reported to host tools (5.8.0).

> ## ⚠️ Upgrading a 16 MB key provisioned before 0.4.8 wipes it
>
> **Export your seed first** ([seed backup](docs/guides/seed-backup.md)).
>
> 0.4.7 gave every image a partition table that fenced the KV store off BOOTSEL.
> On a 16 MB part that table claimed the chip's last sector — which holds
> `0x10FFFF00`, the absolute block the bootrom's RP2350-E10 workaround owns — and
> `picotool` refuses to hand it over, so the 16 MB images never built and 0.4.7
> was never published. **0.4.8 stops the layout one sector short of the top, and
> that moves the store 4 KB down.** A key provisioned with an older 16 MB build
> comes up factory-empty: no passkeys, no OpenPGP or PIV keys, no OATH
> credentials.
>
> This affects the 16 MB flavors only — `display` and `16mb`, and the
> `abrobot-16m` and `waveshare-touch-lcd` board presets. **4 MB and 2 MB keys
> upgrade in place**: their stores end far below the E10 block and their layouts
> are byte-identical to 0.4.7.
>
> Kept here as well as in the release's own notes below: this banner is for
> whoever opens the file, and the copy inside the release section is what the
> release page shows — `release-build.yml` builds the notes from that section
> alone, so a warning only at the top would never reach it. **Carry the copy
> forward into each new version's section while pre-0.4.8 16 MB keys are still
> out there.**

## [Unreleased]

- Inspect recorded sessions in the emulator window. Report missing events,
  unfinished prompts, host USB timings and the first reconnect error.
  Reconnects past the deadline no longer count as successful samples.
- Keep the Windows control pipe open for the final `stop` reply when a
  key shuts down faster than the client reads.
- Recognize the MSVC linker help response in Windows build checks and
  point out a conflicting MSYS `link.exe` on PATH.
- Wait for a stable screen before issuing an input request so a keypad
  still being drawn cannot receive a PIN for a different prompt.
- On Linux, `--sudo-usbip` checks port inventory access before attaching
  and reads the controller records as the importing account.
- Keep Windows screen input responsive while checking the USB controller,
  HID interfaces and PC/SC reader in the background.
- Keep picoem USB deadlines on host time during display rendering while
  preserving the board clock for touch and screen updates.
- Start keys from the Python and Node SDKs on Windows without waiting for
  the owner to exit. Handle busy Python control pipes and an empty PC/SC
  reader list in Windows service sessions.
- Keep Linux virtual keys connected across temporary USB/IP inventory
  failures. Report the client error if the controller stays unavailable.

- Check offline Cargo dependencies for each device build and preserve
  the original revision for a pinned build when a branch moves.

- Wait for a virtual PC/SC reader to leave the system before reconnecting.
  Set `RSK_EMU_MACUSBIP` for a nonstandard MacUSBIP installation.

- Preview device reproduction with `reproduce --check-only`. Use `step`
  to mark application actions and `follow` to check a live repeat.

- Check build prerequisites, select a device version and start cached
  builds through the Python and TypeScript SDKs.

- Select a device revision in an emulator profile. Build a native worker
  or a firmware ELF from bundled or local sources, check prerequisites
  with `doctor --build` and reuse a verified build by ID.

- Run native USB devices behind a private process boundary. The owner
  exports USB and verifies the worker before a host can attach.

- Group emulator commands in the CLI help and reject conflicting USB modes and incompatible provisioning settings before opening a key store.

- Repository scripts are [grouped by task](scripts/README.md). The five
  top-level commands keep their paths. Emulator utilities now live in
  `tools/emu/scripts/` and the RS-Key compatibility suite in `tests/compat/`.

- [RS-Key Emulator](docs/emulator/overview.md) now uses one Rust
  executable for the desktop and command line. A new key uses manual
  presence. Choose native or picoem, save a profile, reconnect a key or
  restore an independent snapshot. Protocol scripts now use `rsk-emu raw`.
- [Device recordings](docs/emulator/control.md#record-a-device-session)
  include a local timeline, JSON statistics and a portable archive.
  Recordings omit credentials and snapshots. Reproduction requires the
  original inputs and starts a separate disposable key.
- The [RS-Key SDK](docs/emulator/sdk.md) exposes `Emulator` and `Device`
  in Python and TypeScript. The optional pytest and Playwright fixtures
  link event intervals to each attempt and retain device reports on
  unexpected failures, including failed cleanup. Application processes
  and test results belong to the caller. The former Lab runner is now
  confined to the repository's Linux guest regression fixtures.
- CCID-only keys report their automatically selected reader to both SDKs.
  Readiness follows the configured interfaces. Python rejects a wait for
  an unavailable OTP keyboard immediately.
- Picoem can prepare a `Yubikey5` profile using the firmware's persistent
  USB settings. Only the native worker receives the `--yubico` switch.
- Interrupting an emulator build with Ctrl+C on Unix cleans up its
  temporary sources and skips the remaining backend.
- Both emulator backends handle QEMU bus reset over usbredir, clear
  transport state and retain flash. The display accepts panel requests
  over inherited pipes. The Windows build uses the native executable.

- The picoem USB host controller now limits IN replies to the requested
  transfer length, matching the native emulator for short PC/SC reads.

- Betterleaks scans staged changes in the pre-commit hook and Git history
  in `check.sh` and CI. Re-enter `nix develop` to pick up the new scanner.

- The opt-in `composite-pqc` feature enables and advertises five draft composite
  ML-DSA/ECDSA and ML-DSA/Ed25519 algorithms. Released `-pqc` builds exclude them.
  Builds without the feature keep composite credentials in storage and skip
  them during sign-in and per-RP credential enumeration. **bcdDevice → 0x0BFF**.

- **Token2 Pico release image.** `rs-key-<tag>-token2-pico.uf2` combines
  the 16 MiB board preset with `pinplus`. It keeps the RS-Key AAGUID and
  USB identity. `strict-up` and `advertise-pqc` stay off.
- **[PIV attestation provisioning](docs/guides/piv.md#attestation).**
  Management authentication now allows importing or generating F9 and
  replacing its certificate independently. ATTEST uses the current issuer,
  including corporate chains, and encodes the device serial as a DER INTEGER.
  **PIV reset, factory reset and offboarding retain F9.** Revoke or rotate
  the issuer before reassignment. Existing self-signed identities load in
  place. Avoid downgrading after provisioning. `rsk offboard` warns before
  confirmation. **bcdDevice → 0x0BFD**, rsk 0.3.60.

- **Rollback and storage diagnostics (#158).** The firmware and
  `rsk secure-boot status` now read the highest set rollback bit after
  majority voting, including skipped versions. Rescue READ `1E/07` and
  `1E/09` distinguish storage recovery (`0020`) from an unreadable fused
  key (`FFFE`). `rsk otp status` explains the ambiguity on older firmware.
  **bcdDevice → 0x0BFC**, rsk 0.3.59.
- **Secure Boot status (#161).** `rsk status`, `rsk inventory list` and
  `rsk-tui` show page 1 and 2 lock completeness separately from hardening.
  Rescue READ `1E/03` with P2 `01` adds those details. P2 `00` retains
  the three-byte reply. `rsk secure-boot status` warns when page 1 already
  blocks further hardening through BOOTSEL. The `LOCKED` requirements are
  unchanged. **bcdDevice → 0x0BFB**, rsk 0.3.58, rsk-tui 0.3.26.
- **TUI dependencies.** rsk-tui 0.3.27 updates `ecdsa` to 0.17.1
  (RUSTSEC-2026-0675) and `elliptic-curve` to 0.14.3, matching the
  firmware and emulator.
- Update `p521` to 0.14.1 for RUSTSEC-2026-0662 in the firmware, emulator, and
  fuzz builds. **bcdDevice → 0x0BFA.**
- **Build-time LED blink timing, and the Token2 Pico's status LED.** Four knobs,
  `LED_IDLE_MS`, `LED_PROCESSING_MS`, `LED_TOUCH_MS` and `LED_BOOT_MS` (`ON,OFF`
  in milliseconds, each `1..=10000`; board files: `[led] idle_ms` and so on), set
  the on/off blink of the `gpio` backend and the `legacy` effect. The defaults are
  the old fixed table, so other builds are unchanged. The build refuses a touch
  timing equal to idle or processing, since on a single-colour LED the timing is
  all that marks the touch prompt. `token2-pico` now drives the board's white LED
  on GPIO25 (the WS2812-footprint part on GPIO22 does not light) with Token2's
  shipped pattern: one 100 ms blink every 3 s when idle, 50/50 ms for touch, and
  200/200 ms for processing. **bcdDevice → 0x0BF9.**
- **Token2 Pico board preset.** `BOARD=token2-pico` selects 16 MiB flash, the
  WS2812 LED on GPIO22, and BOOTSEL for user presence. **bcdDevice → 0x0BF8.**
- Updated the TUI's test-only `serde_json` dependency to 1.0.157 to resolve three
  RustSec advisories.
- **`pinplus` build: Token2 PIN+ PIN complexity.** An opt-in Cargo feature that
  enforces the rule of Token2's PIN+ keys, ported from their published applet
  ([token2/pin_plus_firmware](https://github.com/token2/pin_plus_firmware),
  `CustomFunction.java`). The floor is six code points, as in `strong-pin`. An
  all-digit PIN is refused if every step between neighbours is the same
  (`123456`, `654321`, `000000`, `1357`), if it is a palindrome (`123321`), or if
  a digit appears more than three times in a row (`901111`). Any other PIN needs
  at least ten code points from two of upper case, lower case, digits and
  symbols; a non-ASCII code point counts as a symbol, and control characters are
  refused. A higher `setMinPINLength` still applies to both. The rule runs on the
  host `setPIN`/`changePIN` path and the trusted-display pad, getInfo
  `pinComplexityPolicy` (`0x1B`) answers `true`, and it takes precedence over the
  `strong-pin` shape rule when both features are on. The default build is
  unchanged. **bcdDevice → 0x0BF7.**

## [0.5.0] - 2026-12-03

<!-- @increase-anti-rollback-epoch{"reason": "Older firmware can restore the vendor PIN bypass, P-521 signing defect and weak RSA prime generation."} -->

### TL;DR

- **Back up before upgrading.** Boot migrates readable legacy storage to the
  authenticated format and resumes an interrupted migration. Use v2-aware
  firmware after migration. A 16 MB key provisioned before 0.4.8 still comes up
  factory-empty because the storage offset moved.
- **Check existing keys after upgrading.** Older firmware could generate RSA
  keys with adjacent primes. Check previously device-generated keys and replace
  vulnerable ones; an upgrade does not repair them. Replace P-521 signing keys
  used with hostile inputs of 66 bytes or more on an older build.
- **Block vulnerable firmware downgrades on secured devices.** Choose a rollback
  version above every vulnerable image trusted by the board when signing this
  update. See [anti-rollback](https://github.com/TheMaxMur/RS-Key/blob/v0.5.0/docs/anti-rollback.md).
- **TrustZone in every build.** The Secure worker owns credentials and policy.
  USB framing runs on the Non-secure side. Build the combined image with
  `nix build .#firmware` or `nix develop -c bash scripts/build.sh`.
- **Bitmerse Romu has its own UF2.** Choose the `romu` image for the 2 MiB
  RP2354A board with a discrete RGB LED and a touch pad.
- **Provisioned devices seal OTP page 58 during boot** after migration and
  a flash scrub. PIN-dependent records can delay sealing until migration
  completes. The [production guide](https://github.com/TheMaxMur/RS-Key/blob/v0.5.0/docs/production.md)
  covers the status checks and recovery steps.
- **Authenticated storage and mirrored retry counters.** Damaged or unreadable
  records cause storage errors instead of triggering factory defaults. FIDO,
  PIV and OpenPGP PIN retries and OATH HOTP use the mirrored journal.
- **RSA arithmetic is now in Rust.** Public and private exponentiation, CRT
  and the Montgomery kernels share the Rust implementation on host and device.
  RSA-2048 signing took about 155 ms on the 150 MHz RP2350 in an SRAM benchmark
  that included blinding and the Bellcore check (bcdDevice `0x0BE9`).
- **Compatibility and tools.** PIV serves a default Card Capability Container
  for Windows. The CLI and TUI recognize Linux PC/SC readers by USB serial.
  The Waveshare V2 display supports CST3530 touch. `rsk flash` verifies the
  release signature and pins provenance checks to the release tag when `gh`
  is installed. Seed export requires current host tools (`rsk` 0.3.57 or
  `rsk-tui` 0.3.24); older export requests are refused.

### Detailed changes

- Run PIV RSA-4096 image generation in its own CI job, so it does not share
  the operations suite's three-hour budget. Keep every generated-key signature,
  stack, core1 and SRAM-residue check and the existing per-job time limit.

- Accept cargo-mutants' singular `1 mutant tested` summary in both mutation
  runner modes instead of reporting a completed one-mutant run as unfinished.

- Publish the retired presence scope before clearing cancellation, so a FIDO
  CANCEL arriving between the stores cannot cancel the next local panel prompt
  (bcdDevice `0x0BF6`).

- `rsk` 0.3.57 recovers an abandoned MSE channel and retries its handshake once
  without a reconnect or any seed change.

- Update `curve25519-dalek` to 5.1.0 for RUSTSEC-2026-0620, the AVX-512
  scalar-multiplication defect. RP2350 uses the unaffected serial backend;
  key and credential formats remain unchanged.

- Add a transport regression test that catches a held new-session frame being
  discarded during USB epoch reset.

- Keep silent FIDO assertions, U2F authentication and configuration writes from
  evicting audit history through interleaving or repeated reboots. Repeats reuse
  a matching live entry across boots; the next new host entry still records
  `BOOT`. Enable OpenPGP's crate-wide parser lints and replace unchecked dynamic
  accesses with checked status-word failures (bcdDevice `0x0BF5`). Stored record
  formats and audit export encodings are unchanged.

- Align P-521 ECDSA's message conversion with RFC 6979 for inputs of 66 bytes
  or more, closing nonce-based private-key recovery (C2). Ordinary GPG SHA-512
  signatures are unchanged. Replace keys used with hostile long inputs on an
  older build. Reject empty P-521 and Brainpool ECDSA input before nonce generation.
- Require the device PIN for sensitive vendor commands even when a clientPIN
  token is present (C3). Refuse non-ES256/P-256 credentials through U2F (H2).
- Preserve a live MSE channel on repeated handshakes and bind export token MACs
  to the handshake's device public key (H3). Every export names its handshake
  public key, including without a clientPIN. Use updated `rsk` or `rsk-tui`;
  older export requests are refused.
- Revoke the PIV host session when the panel changes its PIN, PUK or management
  key (H4). Seal the Secure stack before entering Non-secure code (M1).
- Use the checked two-stage page-58 sealing path for legacy `LOCK58`, after a
  fresh scrub (M3). Check current OTP capability before typing a button ticket.
- Preserve cancellation received before a presence wait, reject built-in UV
  while a PIN change is required, charge short OpenPGP old-PIN guesses as failed
  attempts, and accept the access-code portion of a keyboard-HID SWAP frame.
- Correct the FIDO/SSH silent-assertion guides and OATH PIN touch description.
  Legacy import after the latch remains enabled for compatibility; document
  the raw-flash downgrade and its effect on PINs and export finalization (H1).
  These changes use bcdDevice `0x0BF4`, `rsk` 0.3.56 and `rsk-tui` 0.3.24.

- Restart RSA prime searches from independent entropy after every accepted
  prime and enforce the FIPS 186-5 prime-distance bound during generation
  (bcdDevice `0x0BF3`). Existing key records remain readable. Previously
  device-generated RSA keys can have adjacent primes and must be checked
  and replaced if vulnerable; updating firmware does not repair those keys.

- Share cipher 0.5, AEAD 0.6 and crypto-common 0.2 across firmware symmetric
  crypto, preserving legacy CFB/3DES, sealed records, fixed nonce/tag widths
  and ChaCha key wiping (bcdDevice `0x0BF2`, `rsk-tui` 0.3.23).
- Share digest 0.11, SHA-1/SHA-2 0.11 and HMAC/HKDF 0.13 across firmware
  consumers, retaining the local SHA compression cores, PIN derivation and
  existing sealed records (bcdDevice `0x0BF1`, `rsk-tui` 0.3.22).
- Move Ed25519 and X25519 to Dalek 3 with the shared Curve25519 5 backend
  and signature 3 traits, preserving stored keys and credential formats
  (bcdDevice `0x0BF0`).
- Trim unused USB report serialization and allocator backends, keep the RSA
  primality oracle in host tests, share SHAKE and fixed-capacity collections
  across applets, and use local panel options instead of a second display
  driver. Protocols, storage formats and capacities are unchanged
  (bcdDevice `0x0BEF`, `rsk-tui` 0.3.21).

- Derive the FIDO record nonce and legacy CBC IV directly from their inputs
  (bcdDevice 0x0BED). The on-flash formats are unchanged.

- Add the Bitmerse Romu board profile and release image, with its active-high
  touch sensor and common-anode RGB driver from Jaydeep Dhrangdhariya.
  `rsk hw` recognizes the Romu LED driver (bcdDevice 0x0BEC, `rsk` 0.3.55).

- Reject FIDO relying-party records with mismatched domain hashes on read
  and simplify SHA-256 outputs and encrypted-record parsing (bcdDevice 0x0BEB).

- Validate the relying-party hash before sealing legacy FIDO metadata
  (bcdDevice 0x0BEA).

- Speed up RSA-2048 signing with batched blinding inversion and fixed-width
  Montgomery kernels (bcdDevice 0x0BE9).

- Speed up Montgomery squaring and reduction on the RP2350 (bcdDevice 0x0BE8).

- Move RSA Montgomery multiplication, squaring and reduction to Rust on host
  and device. Process four limbs at a time and store prime-sieve residues as
  16-bit values to reduce SRAM use (bcdDevice 0x0BE7).

- Move RSA modular subtraction, the Montgomery inverse and conversion to
  Montgomery form to Rust (bcdDevice 0x0BE6).

- Move RSA private exponentiation and CRT recombination to Rust while
  retaining the Thumb-2 arithmetic (bcdDevice 0x0BE5).

- Run RSA's fixed public exponentiation in Rust, backed by the existing
  Thumb-2 Montgomery arithmetic on the device (bcdDevice 0x0BE4).

- Use `nix build .#firmware` for the default TrustZone image. The duplicate
  `firmware-trustzone` package has been removed.

- Switch the status LED from boot to idle when USB configuration completes,
  before the first applet command (bcdDevice 0x0BE3).

- Serve the PIV Card Capability Container by default for Windows key-container
  opens, while preserving a provisioned container. Support the CST3530 touch
  controller on the Waveshare V2 display board (bcdDevice 0x0BE2).
- Recognize the RS-Key PC/SC reader by its USB serial when Linux pcscd uses the
  driver's friendly name (CLI and TUI).

- Run display firmware images with `rsk-emu --image --display`: capture ST7789
  pixels from PIO, deliver CST328 touch reports over I2C1, and show the panel in
  SDL. Add headless image-time tap input and a display-image laboratory for
  consent, cancellation and the device, FIDO and CCID PIN paths.

- Cancel the background RSA prime candidate at Lucas progress boundaries once
  the key is complete (bcdDevice 0x0BE1). Retain the Miller-Rabin and extra-strong
  Lucas acceptance checks and wipe the abandoned candidate before core1 idles.
  This bounds the unfinished Lucas sequence without delaying the key response.

- Initialize the storage backend, filesystem and USB message buffers in static
  memory instead of returning large values through constructor stack frames
  (bcdDevice 0x0BE0). Bind the storage key source once before boot admission.
  Resolve counter banks into caller-owned results and group SHA-256 expansion
  and rounds to bound the unoptimized core1 stack. Build applet handlers on the
  worker's first poll and share the wiped Non-secure reply buffer
  under the existing exchange mutex. Reuse CTAPHID reply await sites and avoid
  temporary ML-DSA polynomial-vector copies during key expansion and signing.
  Reuse dead signing scratch while preserving byte-exact signatures. The
  constant initializers raise the approved image budget from 952 to 1024 KiB;
  the Secure and Non-secure stack floors are unchanged. Boards with at most
  2 MiB flash construct the backend at runtime to preserve their code space
  without moving either storage partition.

- Abort partial CTAPHID reassembly when the USB session changes, before wiping
  its buffer (bcdDevice 0x0BDF). A new channel can start immediately and a stale
  continuation no longer produces a response in the new session.

- Give each synthetic PIV-history emulator boot fresh TCP listener ports,
  including boots in the next seed. ARM-image replay no longer stops at its
  first reboot when an inspection socket remains in `TIME_WAIT`.

- Expand hostile Non-secure image checks to peripheral grants, DMA channels and
  atomic register aliases, with live NS RAM controls (bcdDevice 0x0BDE).
  Identify SecureFault addresses separately from bus faults, compare complete
  SRAM8/9 code/padding with the ELF, and exercise RSA session events and
  authorized fatal-fault recovery with disposable images.

- Add hostile NS USBCTRL write and DMA register probes alongside the read probe
  (bcdDevice 0x0BDD; test coverage, no applet behavior change). Check the
  actual LDR/STR instruction in the NS ELF, the access fault and terminal
  USB/DPRAM cleanup.

- Run the hostile Non-secure USBCTRL read and fatal USB/DPRAM fence check in
  the image suite. Keep hostile, gateway-probe and ordinary build settings
  separate even when probe variables are inherited from the shell.

- Exercise TrustZone worker gateway range and selector probes in the image
  suite (bcdDevice 0x0BDC; test coverage, no applet behavior change), with
  valid-buffer controls and an explicit completion diagnostic. Test probes
  remain absent from ordinary firmware.

- Move the firmware entry point to `scripts/build.sh` (bcdDevice 0x0BDB;
  build refactor, no applet behavior change). It inherits exported
  environment variables, combines `FEATURES` with Cargo feature arguments,
  forwards common Cargo options to all three TrustZone stages and supports
  custom output directories without mixing Secure and Non-secure artifacts.

- Fix picotool's ECDSA DER/RAW conversion for leading-zero scalars in the pinned
  Nix tool. Signing now verifies the bytes written to the image; the gate also
  reopens the sealed ELF and requires a verified hash and signature.

- Make TrustZone mandatory for every authenticator build (bcdDevice 0x0BDA):
  remove the monolithic firmware and legacy Nix package, refuse bare Cargo
  builds, and halt the import-library ELF before initialization without NS.
  Build and image checks now consume the combined image and independent NS ELF.

### bcdDevice → 0x0BD9: refreshed build environment

- Refresh the Nix inputs and use Rust 1.99.1, with matching LLVM tools for the
  coverage package's own test suite.
- Align the legacy, Secure and wipe `.text` sections to their actual input
  alignment after the boot block, fixing the linker warning reported in #136.
- Preserve Secure SRAM placement and XIP cache groups with Rust v0 symbols.
- Regenerate IBM Plex tables from the updated font and rasterizer packages;
  glyph metrics and table sizes are unchanged.
- Keep the picoem model and its TrustZone changes in the external fork, pinned
  by Cargo Git revision. Image suites and model checks remain in the RS-Key gate.

### bcdDevice → 0x0BD8: TrustZone by default and complete debug hardening

- Standard Nix packages, CI artifacts and local build recipes now use the
  combined Secure/Non-secure image. Firmware features and documented environment
  knobs reach both Secure links; NS receives its `strict-config` transport policy.
- CLI 0.3.53 hardens both `DEBUG_DISABLE` and `SECURE_DEBUG_DISABLE`, verifies
  all eight CRIT1 copies, resumes partial writes and refuses to lock incomplete
  hardening. CLI and firmware status decode physical OTP copies and require
  complete debug and page-lock copies before reporting `LOCKED`.
- CI and image suites run on pushes to `develop` as well as `main` and PRs.
  The TUI development command and native libraries live in `nix develop .#tui`;
  the full gate retains its TUI checks in that environment.

- **bcdDevice → 0x0BD7: automatic OTP sealing.** Boot validates page-58 keys and chaff,
  migrates device-sealed records, completes a fresh flash scrub, then permanently
  closes BOOTSEL/non-secure key access and the pre-OTP migration arms. This also
  runs on upgrades of already fused but unlocked devices, including legacy
  `0x3C3C3C` locks. PIN-dependent migration delays sealing; invalid or incomplete
  provisioning refuses it. TrustZone performs this in Secure code before
  starting Non-secure transports. A scrubbed restart refreshes the latch bindings.
  All access-lock copies are verified before the Secure read-only latch is burnt.
  A torn latch whose majority already closes Secure writes is reported separately;
  ROM cannot complete its remaining bits, and boot does not repeatedly try.
  If that old tear left BOOTSEL/Non-secure access open, root reads and migration
  are blocked in recovery instead of treating the device as sealed.
- **CLI 0.3.52:** `rsk otp burn` independently reads back keys and chaff, then
  reboots into automatic sealing. It no longer trusts picotool's exit status
  alone. `rsk otp status` reports completion or the action still needed, and
  discovers Linux readers by the rescue protocol. `lock-page58` remains only
  for servicing older firmware.

- **bcdDevice → 0x0BD6:** accelerate Brainpool signing and public-key generation
  with constant-time fixed-base tables, and ECDH with Jacobian mixed addition.
  Preserve deterministic signatures, scalar and peer validation, and stored keys.
  Pack counter snapshots into body pages before checkpoint publication, reducing
  repeated flash programs during PIN/HOTP rotation. Stored bytes, capacity,
  full-bank authentication, mirrored acknowledgment and rollback floors are unchanged.
  Use the complete doubling formula in the secp256k1 comb and group hot
  secp256k1 callees within one XIP cache way.
  Reuse mixed addition for the public P-521 ECDH table, removing a duplicate
  full-projective formula; keep the complete doubling formula outside the hot
  fixed-base selection loop. Keep the Ed25519 loop and shared field arithmetic
  on disjoint XIP cache indices. Skip two always-zero leading radix-16 digits
  in P-521 ECDH and execute the checked storage reader from existing Secure RX SRAM.
  Group the P-384 comb with its hot field callees.
  Keep X25519's constant-time barrier and public ladder multiplier in its code
  group. Precompute only the public `NO-OTP` HMAC pad states, preserving fresh
  OTP reads and the fused-key path. Poll USB writes directly without an extra
  async adapter; USB reset handling, cleanup and retry bounds are unchanged.

- **bcdDevice → 0x0BB6:** derive U2F and attestation public points only when
  needed, using the existing constant-time P-256 comb. Authentication and
  attestation signing no longer calculate an unused public key. Credential
  formats, signatures, presence checks and counter publication are unchanged.

- **bcdDevice → 0x0BB0:** append each counter record's header and value together,
  and end raw-bank write chunks at physical page boundaries, reducing repeated
  flash programming during PIN retry and HOTP updates. The
  record encoding, MAC checks, mirrored publication and rollback floors are
  unchanged. Existing `0x0BA8` stores remain compatible in both directions.

- **bcdDevice → 0x0BA8:** move PIN retry updates and encrypted HOTP moving
  factors into the mirrored counter journal. Verifier-bearing PIN records and
  HOTP credentials bind counters to their main publication generation; public
  PIV/OpenPGP retry records are authoritative in the counter journal.
  Existing records migrate on their first update;
  replacement and deletion cannot inherit an older owner's counter. Retry
  charging still precedes comparison, and both counter copies precede success.
  The counter journal now retains an authenticated live rollback floor across
  errors, as the main journal does. Earlier v2 firmware refuses the extended store
  after migration; reinstalling this build resumes it without a reset.
  P-384 field addition, subtraction and doubling stay out of line on 32-bit
  targets, improving P-384 latency without changing arithmetic. TrustZone keeps
  P-256 point addition and field inversion beside its multiplication loop in
  Secure SRAM, avoiding the measured P-256 layout regression.

- **bcdDevice → 0x0B83:** reuse command-local HMAC setup within complete
  directory passes, reducing PIN retry and HOTP update
  work. Every value is still read and authenticated at the same points; root
  observations, rollback floors, publication order and persistent formats are
  unchanged. No keyed state is kept between storage operations. P-256 ECDH
  uses the same multiplication in Secure SRAM; P-256/P-384 decoding stays in
  separate frames without changing point validation.

- **bcdDevice → 0x0B70:** close main-journal and counter appends by freshly
  checking both complete banks against the authenticated prefix and exact new
  records, without replaying every older record's MAC. Compact SHA prefix state
  stays in protected RAM; its reread partial block is authenticated before use.
  PIN retry writes, HOTP advances and OpenPGP signatures retain both durable
  publications, full payload checks, rollback floors and power-cut recovery.
  Existing records need no migration; cold mounts and compaction still replay.
  GET RESPONSE tails reuse the public OTP-status mirror from the producing
  command; new APDUs and OTP operations still refresh it.

- **bcdDevice → 0x0B66:** reuse authenticated counter locations after
  fresh full-bank fingerprint and erased-tail checks; keep complete value MACs,
  changed-bank recovery, and both durable publications. Unpublished-value cleanup
  skips bodies of already-published files during its read-only walk and avoids
  duplicate validation when it changed nothing. Keep ordinary lookup futures
  separate, optimize the store for speed, and group the hot X25519 loop within
  one XIP cache way. Enable the existing constant-time Ed25519 base-point tables.
  Existing storage formats,
  capacities, root checks, and rollback policy are unchanged.

- **bcdDevice → 0x0B55:** Reuse the verified main-journal append position
  after checking both complete physical journals and the mounted authority.
  A completed write retains its authenticated mount for the next read.
  PIN retry and OATH HOTP updates avoid redundant history scans; publication,
  payload checks, recovery, persistent formats and retry ordering are unchanged.

- Correct the cross-applet fuzz oracle's OATH authorization and credential
  lifecycle model, including code removal, command chaining and DELETE's BER
  fields. Production authorization and persistent formats are unchanged.

- **bcdDevice → 0x0B46:** Consolidate the accepted TrustZone firmware and
  correlated storage-fault test support on develop. The build identity advances;
  device behavior, persistent formats and authentication remain unchanged.

- **bcdDevice → 0x0B45:** Size the TrustZone CCID reply scratch buffer for
  the existing CCID response limit, avoiding FIDO-sized initialization and
  cleanup on APDU exchanges. Maximum responses, session checks and complete
  buffer cleanup remain unchanged.

- **bcdDevice → 0x0B44:** Use four signed comb groups for P-521 public-key
  derivation and nonce commitments, including deterministic OpenPGP signatures
  and authentication. P-521 agreement uses constant-time Jacobian formulas;
  TrustZone executes the existing field products from read-only Secure SRAM8/9.
  P-384 field squaring on 32-bit targets computes symmetric cross products once,
  with fixed operation counts and the same canonical Montgomery result.
  Scalar and peer-point validation, RFC6979 retries, authentication, rollback
  checks and complete secret cleanup retain their existing contracts. Existing
  keys need no migration; stack, heap and buffer capacities are retained.

- **bcdDevice → 0x0B23:** Avoid deriving an unused public key on each
  OpenPGP P-521 or Brainpool P-256/P-384 signature. The deterministic RFC6979 signer, scalar validation,
  signature encoding and secret cleanup retain their existing contracts.
  P-384 signing omits the RFC6979 state update after an accepted nonce; rejected
  candidates still follow the same retry sequence. P-384 ECDH uses equivalent
  bilinear Z-coordinate formulas to reduce field additions.
  TrustZone places repeated AES-GCM blocks, EC selection and field arithmetic,
  RSA integer operations, heap cleanup, record verification and single-message
  SHA-256 in
  read-only Secure SRAM. P-256 carries the protected borrow between words
  without intermediate mask conversions and keeps the correction inline.
  P-521's 17-word integer subtraction on 32-bit targets also carries the
  protected borrow directly; other integer widths keep the upstream word loop. P-256 field squaring uses a symmetric product
  kernel with fixed eight-word cross terms and the same Montgomery reduction.
  Authentication checks are unchanged.

- **bcdDevice → 0x0B0F:** Update `crypto-bigint` from 0.7.5 to 0.7.6
  across the firmware, emulator, TUI and fuzz lockfiles. This addresses
  RUSTSEC-2026-0387, including secret-dependent branches in arithmetic intended
  to be constant-time. TUI 0.3.19 uses P-256 0.14 for its ECDH and identity
  verification paths, removing its remaining vulnerable 0.5.5 dependency.
  No advisory exception is added.

- **bcdDevice → 0x0B05:** Keep shared memory-copy and clearing helpers in
  read-only Secure SRAM alongside the TrustZone verifier. Persistent formats,
  authentication checks and secret wiping remain unchanged.

- **bcdDevice → 0x0AFF:** Reuse HMAC key pads within each authenticated
  counter-bank scan and keep the public SHA-256 initial vector in Secure
  read-only SRAM. Every record, sequence and erased tail is still checked.
  HMAC pads are reused only within a scan; existing Secret drops and Secure
  stack sweeps still cover keyed state. Storage formats and replica recovery
  remain unchanged.

- **bcdDevice → 0x0AF7; TUI → 0.3.18:** Update `ctutils` to 0.4.5 in all
  four Rust workspaces to address RUSTSEC-2026-0385: compiler optimization of
  constant-time mask generation and 128-bit comparisons on 32-bit targets.
  Existing keys and persistent records remain compatible without a reset.

- **bcdDevice → 0x0ADF:** Reduce TrustZone CCID continuation and initial OpenPGP
  response latency with a bounded retry of busy Bulk IN writes. Each retry keeps
  the USB lifecycle, fault and epoch checks; full packet cleanup completes before
  notifying Non-secure. Storage authentication and rollback checks are unchanged.

- **bcdDevice → 0x0ADE:** Use the shared aligned SRAM wipe for the complete
  64-byte Secure gateway packet and the Non-secure endpoint/control IN packets.
  Full cleanup on normal and error exits, future cancellation, epoch checks,
  control abandonment and serialization ordering are retained.

- **bcdDevice → 0x0ADD:** Skip unused zero-length USB packet bookkeeping in
  TrustZone CCID transfers. Session and epoch checks, complete buffer/stack
  cleanup, active ZLP retirement and CCID capacity are unchanged. Existing keys
  and records remain compatible without a reset.

- **bcdDevice → 0x0ADC:** Reduce shared SHA-256 and authenticated getInfo/OpenPGP
  read latency by unrolling schedule expansion and avoiding a redundant schedule
  copy. The complete schedule and chaining state remain wiped through `Secret`;
  full hashes/MACs, fresh Root reads, rollback floors and cleanup before
  publication are unchanged. Existing records upgrade without a reset.

- **bcdDevice → 0x0ADB:** Reduce authenticated getInfo and OpenPGP latency with
  fully unrolled software SHA-256 rounds, Secure RX SRAM placement of the
  existing HKDF/DRBG helpers, and a full dead-stack sweep in 32-word groups.
  Complete hashes/MACs, fresh Root reads, rollback floors, DRBG Generate/reseed
  boundaries and cleanup before publication stay unchanged. Existing records
  remain compatible without a reset.

- **bcdDevice → 0x0ADA:** Run the shared SHA-256 compression/finalization and HMAC template functions
  from Secure RX SRAM in the TrustZone build to reduce getInfo and OpenPGP
  read latency. Existing records, full hashes and MACs, fresh Root checks,
  rollback floors and complete buffer/stack cleanup are unchanged.

- **bcdDevice → 0x0AD9:** Accelerate the shared storage verifier, FIDO getInfo
  and OpenPGP reads with an eight-round software SHA-256 core. Full record
  hashing, MAC inputs, fresh Root checks and rollback floors stay unchanged;
  chaining state and the working schedule are wiped through `Secret`.

- **bcdDevice → 0x0AD8:** Clear the complete Non-secure gateway reply buffer
  with aligned volatile word stores. Every reply, abandoned session and dropped
  pending future keeps the same full-buffer cleanup before ticket release.


- **bcdDevice → 0x0AD7:** Clear both complete command response buffers with
  aligned volatile word stores and byte edges. The full array extents, cleanup
  on each command and dead-stack sweep before reply publication are preserved.


- **bcdDevice → 0x0AD6:** Use the full wiped scratch for a Main read-tag miss,
  so a larger neighboring value does not force a second lookup and repeated
  authentication. A successful first lookup seeds its read tag immediately.
  Tag hits retain bounded scratch; fresh root, binding, complete value proofs
  and the mounted version floor are unchanged.

- **bcdDevice → 0x0AD5:** Reuse authenticated Main read metadata without
  repeating HKDF and the binding and record MAC checks on each warm lookup.
  A warm tag hit reads OTP and verifies a full 32-byte software HMAC over the
  exact mounted version and, for present files, the entry and complete value
  digest. Cold reads and tag misses retain the original binding and record proofs.
  Only metadata and tags survive a read. Main clears these hints before mutation
  and on read errors while retaining the version floor. Persistent formats and
  capacities remain unchanged.

- **bcdDevice → 0x0AD4:** Reduce Non-secure backup USB polling from every
  millisecond to every 16 ms, leaving more CPU time for authenticated storage
  reads. Secure progress interrupts still wake waiters immediately; missed
  notifications can add up to 15 ms per wait. Root, payload and USB-epoch
  checks and Secure stack cleanup are unchanged.

- **bcdDevice → 0x0AD3:** Prepare the Main read HMAC key once for the mounted
  authority and requested record checks. The context exists only within that
  backend read; each later read freshly derives its root and verifies both MACs.

- **bcdDevice → 0x0AD2:** Wake Non-secure USB tasks on Secure USB and worker
  progress instead of waiting for each polling interval. A one-millisecond
  fallback remains. Publish replies and completed resets only after command
  futures return and the Secure dead-stack sweep finishes; gateway span, ticket
  and USB-epoch checks remain unchanged.

- **bcdDevice → 0x0AD1:** Read the OpenPGP key-origin record once when building
  key information, instead of once per present signing, decryption and
  authentication key. Each response reads afresh; absent, short, invalid or
  unreadable origins still report imported. Attestation-key behavior is unchanged.

- **bcdDevice → 0x0AD0:** Shorten warm authenticated reads by lending flash only
  the aligned scratch span required for the requested value. That whole span is
  wiped on every exit, including partial I/O failures; cold reads and recovery
  keep the full scratch cleanup. Fresh root, mounted-directory binding and full
  payload authentication remain mandatory. Formats and capacities are unchanged.

- **bcdDevice → 0x0ACF:** Reuse the complete authenticated main directory in
  protected RAM between storage reads. Each read freshly derives its root and
  authenticates the complete requested payload against its mounted version;
  absence comes from the complete directory. Journal scans remain mandatory
  before mutations and when rebuilding the directory. Retain exact publication
  progress across errors and remounts to refuse live rollback and substitution.
  Unrelated journal damage is detected when those journals are consumed, rather
  than on every warm read. Persistent formats and capacities are unchanged.

- **bcdDevice → 0x0ACE:** Check erased journal tails directly from the flash stream
  instead of copying them through SRAM. Each backend read retains fresh checks
  of both complete banks, their tails, the root and each complete payload MAC;
  Every FIFO word and final transfer progress remain checked. QSPI mode checks
  and the 100 ms wait bound keep their existing 4 KiB transfer boundaries.

- **bcdDevice → 0x0ACD:** Shorten shared storage reads after long update histories: at mount, checkpoint
  authenticated main journals when obsolete history can release at least half a
  bank. Live files, counters, sequence and record formats are preserved. This
  maintenance adds erases and startup work when due; every read still freshly
  checks both complete banks, erased tails, root and full payload MAC.

- Accelerate P-384 field products on 32-bit targets with a modulus-specific,
  constant-time Montgomery CIOS kernel. ECDH, ECDSA commitments and public-key
  derivation retain canonical results, point validation and secret cleanup.
  Existing credentials and flash records are unchanged. bcdDevice `0x0ACC`.

- Accelerate P-384 ECDH with Jacobian doubling and mixed addition. Signed
  windows retain fixed work, full table selection and masked equality,
  opposite-point and identity handling. Peer validation, errors and shared
  secrets are unchanged. bcdDevice `0x0ACB`.

- Use compact software SHA-2 rounds for the firmware's RustCrypto 0.11
  dependency paths, reducing P-384 deterministic-signature latency and code
  size on Cortex-M33. Nonces, signatures and validation remain unchanged.
  bcdDevice `0x0ACA`.

- Use command-free continuous Quad reads on the allowlisted Puya flash, at the
  existing clock rate. A single-word priming transaction precedes a full probe;
  failed probes release enhanced read mode, restore QMI and verify the old mode.
  Fresh bank, erased-tail and record authentication checks are unchanged.
  bcdDevice `0x0AC9`.

- Halve P-384 comb doublings again with four centered signed groups and a
  public correction point. Table decoding still validates every point; selection
  and sign application use fixed work for every scalar. bcdDevice `0x0AC8`.

- Reduce P-384 public-key and ECDSA commitment work with two fixed-base comb
  groups and the curve library's complete doubling formula. Fixed loop counts,
  full constant-time table selection, coordinate validation and sealed-key /
  certificate checks remain in place. This shortens the first PIV SELECT and
  its delay to queued commands. bcdDevice `0x0AC7`.

- Feed complete SHA-256 blocks with straight-line word writes and peripheral
  byte swapping in the shared flash backend. Eager readiness, error and timeout
  checks still run before and after each block; full fresh bank, tail, root and
  payload checks are unchanged. Records remain compatible. bcdDevice `0x0AC6`.

- Batch fresh page-state probes across adjacent page boundaries in the shared
  storage backend. Both bytes are bounds-checked before uncached reads; successor
  and wrap checks remain fresh. Both whole journal banks, erased tails, the root
  and full payload MAC are still checked on each backend read. No record format
  or capacity changes. bcdDevice `0x0AC5`.

- Read each variable OpenPGP GET DATA child once, using the authenticated read's
  returned length instead of separate existence and size probes. An unreadable
  child refuses the complete template. Fresh storage checks and record formats
  are unchanged. bcdDevice `0x0AC4`.

- Reduce CPU overhead in shared flash reads: poll FIFO readiness without
  counting words, and read one-byte page-state probes through the translated
  uncached XIP window. Bounds, stream completion and stall checks, fresh bank
  and root checks, and full payload authentication are retained. Record formats
  are unchanged. bcdDevice `0x0AC3`.

- Reduce shared storage-read latency by checking the peer journal bank before
  the selected bank when reusing its parsed directory. Each backend read still
  checks both whole banks, erased tails, the fresh root and the full payload
  MAC. Cold resolution and record formats are unchanged. bcdDevice `0x0AC2`.

- Reduce authenticated storage-read latency with a simpler checked XIP FIFO
  loop. Load each existing PIV management and attestation key once during the
  first SELECT, retaining fresh backend checks and the existing sealed formats.
  A failed management-key read now explicitly refuses SELECT; malformed seals
  still leave certificate access and recovery available. bcdDevice `0x0AC1`.

- Accelerate shared storage reads on matching Waveshare RP2350-One boards with
  volatile Quad Enable and checked Quad SPI timing. Park core1 in SRAM before
  changing the read mode, preserve protection bits, and retain every fresh bank,
  tail, root and payload check. Existing records remain compatible.
  bcdDevice `0x0AC0`.

- Avoid duplicate OpenPGP status, fingerprint and timestamp reads on
  authenticated storage. Each value still receives its normal fresh storage
  checks; records and response formats remain compatible. bcdDevice `0x0ABF`.

- Accelerate FIDO getInfo with RP2350 hardware SHA-256, checked CPU flash
  streaming and one command-local persistent-token load. Restore the TrustZone
  HID interval to 1 ms. Keep fresh checks of both banks, erased tails, payload
  authentication and recovery; existing flash records remain compatible.
  bcdDevice `0x0ABE`.

- Fix multi-second FIDO getInfo latency on RP2350: reuse the parsed storage
  directory only after freshly checking both journal banks, keep payload and
  page-recovery checks, and use compact SHA-256 on the device to fit the XIP
  cache. Existing flash records remain compatible. bcdDevice `0x0ABD`.

- Fix display-image cold boot in the emulator: latch PIO TXSTALL on actual
  empty pulls, complete I2C NACKs and route UART1/SPI1/I2C1 at their RP2350
  addresses.

- Bound image-laboratory CTAP requests by device time with a separate host
  watchdog, retain transport timing and refuse USB keepalive gaps over 500 ms.
  Native test clients keep their existing deadline.

- Integrate the current develop storage recovery and host-test contracts
  with the TrustZone transport build. Preserve Secure USB lifecycle
  ownership and bank-aware stack measurements.
  bcdDevice `0x0ABB` → `0x0ABC`.

- Image laboratory measurements track Secure and Non-secure core0 main stacks
  separately and check both bounds. A TrustZone image no longer fails `begin`
  because its active Non-secure stack is outside the Secure ELF allocation.

- TrustZone preserves an acknowledged USB configuration across the next SETUP and revokes authorization when HAL first observes a reset or suspend after the raw register snapshot (`bcdDevice 0x0ABB`).

- TrustZone OTP HID status follows Secure applet updates and CCID SELECT, so YubiKit observes the current program sequence and slot flags (`bcdDevice 0x0AB0`).

- TrustZone retires an unconsumed CCID terminating ZLP when the host starts its next command, preserving 3072-byte transfers and the endpoint data toggle (`bcdDevice 0x0AAF`).

- TrustZone USB lifecycle revocation is Secure-only: delayed Non-secure reset callbacks no longer erase a new APDU session, and CCID ABORT state is scoped to the Secure USB epoch (`bcdDevice 0x0AAE`).

- TrustZone no-touch builds keep the timeout-import lint expectation only for headless, non-display configurations; builds with LED services now pass strict clippy (`bcdDevice 0x0AAD`, no runtime behavior change).

- TrustZone S/NS builds share the root Cargo workspace, dependency pins and lockfile; NS remains excluded from host-only rows and is compiled by the device gate (`bcdDevice 0x0AAC`).

- TrustZone bcdDevice 0x0AAB: production boot keeps Secure touch, LED and display
  tasks, including display CCID PIN entry. One generated S/NS/NSC layout follows
  2/4/16 MiB profiles without moving KV bounds. The combined touch image includes
  its partition table and has an offline unsigned Nix builder. Startup validates
  NS vectors and clears register state; fatal S faults fence gateways and USB.

- TrustZone bcdDevice 0x0AAA: Non-secure USB descriptors now use a bounded public
  Secure boot snapshot (effective VID/PID, strings, version, interface mask and
  ATR), including persisted PHY overrides. Synthetic getInfo delay and gateway
  startup probes are explicit test switches; NS no longer parses Secure main.rs.

- TrustZone (bcdDevice 0x0AA9): explicitly grant bus resources before NS entry,
  lock Secure DMA channels, configure both Secure MPUs and the NS MPU, and
  isolate RAM-resident code. Preserve the HAL boot2 flash path through a bounded
  Secure stack execution window with NS interrupts masked.

- TrustZone (bcdDevice 0x0AA8): keep USB controller, DPRAM, lifecycle observation
  and EP0 execution in Secure; expose bounded packet operations to Non-secure
  transports. Bind every response fragment to its request epoch and stop a
  CTAPHID response at the first disabled endpoint.

- Image emulation: preserve outer lazy-FPU state across a nested basic IRQ
  return; report invalid EXC_RETURN in CFSR.INVPC, without falsely setting
  UNDEFINSTR for every UsageFault.

- TrustZone prototype USB-wide reset drops every applet's volatile authorization,
  selection, chained/held replies and queued OTP output; preserves the FIDO
  per-boot PIN failure budget. ICC reset remains transport-specific.
  Firmware bcdDevice `0x0AA7`.

- Enforce DMA channel and interrupt security, logical-address MPU rules and
  DMA-master bus filters in the image model. Reject processor-local accesses
  and privilege escalation through controller self-access, chaining and DREQs;
  report bus errors without contaminating CPU fault state.

- Bank the image emulator's SIO FIFOs, spinlocks, doorbells and interrupt lines
  by security state; enforce GPIO masks and core-local peripheral ownership,
  including the GPIO coprocessor and threaded handoff.

- Apply RP2350 ACCESSCTRL master and privilege filters to emulator CPU accesses,
  including instruction fetches and mounted MMIO. Model controller locks,
  password writes, restricted Non-secure grants and Secure-only Boot RAM;
  ROM hooks cannot bypass these filters.

- Keep the emulator's Secure special-register banks inaccessible to Non-secure
  MRS/MSR aliases. Validate exception returns and Secure stack signatures before
  restoring state; preserve valid Secure/Non-secure interrupt returns. Run the
  vendored CPU model tests in the existing quality gate.

- Make the image emulator enforce CPU Secure/Non-secure memory attribution,
  checked NSC entry, MPU permissions and SecureFault status. Cache hits and ROM
  hooks cannot bypass fetch checks. The two picoem libraries and pinned A4 ROM
  are kept locally so a clean checkout builds the tested model.

- TrustZone: record the production trust boundary and Secure USB reset observer
  decision in one documentation page, and share the transport/worker ABI through
  `rsk-usb` instead of including a source file across firmware directories.
  Refactor: request/reply values and command behavior are unchanged.
  bcdDevice `0x0AA5` → `0x0AA6`.

- Add an experimental TrustZone transport build: USB/CTAPHID/CCID/OTP framing
  runs Non-secure while the existing worker and applets remain Secure. A
  three-second synchronous getInfo workload exercises keepalive scheduling.
  Image tests also verify RSA-2048 and ML-DSA-44/65/87 operations with keepalive
  timestamps taken at USB completion.
  The first prototype is a 4 MiB no-touch test image without display support.
  bcdDevice `0x0AA3` → `0x0AA4`.

- Keep TrustZone transport replies scoped to their request and USB session.
  Processing CTAPHID_CANCEL and two-phase CCID ABORT discard the old response;
  USB reset/disconnect clear applet authorization before accepting new work,
  preserving the per-boot FIDO PIN failure budget. bcdDevice `0x0AA4` → `0x0AA5`.

- Extend the storage-fault doubles and stateful fuzz seeds: `Silent`'s refused
  read-back, a second cut during recovery, the credential/config/PIV/reset and
  authenticated-store seeds, and the cross-applet OATH record-lifecycle oracle.
  Behaviour is unchanged; the build counter advances because the test-util code
  lives in `crates/rsk-fs/src/storage.rs`, which is shipped code.
  bcdDevice `0x0AA7` → `0x0AA8`.

- Complete the bounded USB oracle requirement matrix for confirmed profiles:
  command-specific grammar, field/length/numeric/string boundaries, populated
  private references, authorization/cursor lifetimes, native CCID/USB faults,
  keyboard/button/pinpad input, applet reset isolation and cross-interface
  cancellation, quotas, shared configuration and processing. Reconcile uncertain
  writes through whole old/new/partial-state and private-key witnesses, retain
  genuinely unknown outcomes, and halt mutations after failed recovery. Add
  offline public foreign-reference proofs, seeded state histories and fresh
  semantic-recipe minimization that preserves the original failure. Separate
  warmups and witnessed session populations; omit latency ratios for mismatched
  contexts or results. Scenario revision 3 requires fresh comparable captures.
  Independent fault peers test the actual runner paths. Physical captures are
  unperformed, external model-specific catalogs remain unknown, and Trezor's
  wallet remains outside the recorder's allowed surface.

- Add the host-only USB oracle recorder under `tests/interop`: durable raw
  CTAPHID/APDU captures, per-request monotonic timing, independently checked
  FIDO/U2F, OATH/OTP, PIV and OpenPGP fixtures, explicit Trezor FIDO-only routing,
  offline comparison and partial matrix coverage reporting. Include offline
  catalog expansion, structural refusal/recovery cases, witnessed OATH/FIDO/card
  state transitions, raw report faults, cross-writer configuration-lock checks,
  MSE/audit cryptography, and separate permissions for PIN/config changes and
  applet reset. Expand the remaining numbered families into executable lifecycle,
  slot/algorithm/policy, optional-extension, keyboard/pinpad, transport and
  cross-applet scenarios. Include bounded PIN failure cycles, cryptographic
  seed/identity witnesses, reset isolation, explicit reconnection binding and
  cleanup failures that retain the original failed verdict. All 182 numbered
  families have catalog entries; tags do not certify complete variation coverage.
  Physical verification and model-specific external vendor catalogs remain pending.

- Measure the host tools in their own workspaces (Phase 6): the Python CLI's
  invalid-argument exit and its two JSON streams (`status --json`,
  `inventory list --json`), and process-level contract tests for `tools/tui`'s
  one-shot flags and `tools/emu`'s argument and bind refusals. The totals are
  host-tool measurements, not folded into the firmware core percentage.
  `rsk` → `0.3.51`, `rsk-tui` → `0.3.17`; `rsk-emu` keeps its version.

- Add the test-only torn-write storage double (`faults::Torn`) and its read-back
  oracle. Behaviour is unchanged: the module is `cfg(test-util)`, but the row
  counts builds and `storage.rs` is shipped code.
  bcdDevice `0x0AA6` → `0x0AA7`.

- Fix the at-rest scrub re-arm's marker probe to ask the medium rather than the
  present-cache, and fail OTP-PIN VERIFY closed when the re-arm cannot be shown
  to have landed. `request_rescrub` deletes `EF_HARDENED` and re-reads it, but
  `delete` marks the marker absent from its own present bit, so the
  cache-satisfied probe answered "gone" without asking the backend; a medium
  whose `remove` reported `Ok` without applying it left the marker live under a
  standing `Ok(Rearmed)`, and the next boot's lap skipped. The new
  `Fs::try_medium_has_data` reads the marker past `known_absent` and keeps the
  `Storage::last_error` discipline; a swallowed tombstone now returns
  `MemoryFatal` and latches `Fs::rescrub_refused`, and `cmd_verify_otp_pin`
  answers `MEMORY_FAILURE` rather than succeeding with the record un-upgraded,
  matching `cmd_change_otp_pin`.
  bcdDevice `0x0AA5` → `0x0AA6`.

- Revert the medium-probing at-rest re-arm fix. The marker probe is again
  answered from the present cache, so a backend that reports a successful
  `remove` without applying it can still leave `EF_HARDENED` live behind an
  `Ok(Rearmed)`; the finding and its reproduction stay recorded as an open item
  in the testing roadmap. Behavior matches `0x0AA4`; the build counter advances
  because the reverted change could reach the image.
  bcdDevice `0x0AA4` → `0x0AA5`.

- Pin the OpenPGP pending mutation controls: counter lanes and persisted origin
  order, the maximum AES/RSA sealed-record edges, the session-drop wipe
  observer, exact-size AES PSO, the default algorithm attribute and the BER
  long-form ECDH walk. Firmware behavior is unchanged; the build counter
  advances for changes within a production crate's gated region and a
  visibility-only helper export, as required by the existing bcd gate.
  bcdDevice `0x0AA3` → `0x0AA4`.

- Keep resident FIDO discovery's first assertion and continuation queue in the
  same order, including equal creation times and more matches than the queue
  holds. Each reported credential is returned once; the bounded queue retains
  the newest matches. Storage and queue capacities are unchanged.
  bcdDevice `0x0AA2` → `0x0AA3`.

- Run mutation tests in one Docker container capped at 4 GiB with no swap,
  one mutant and one test at a time. Native mutation entry points refuse an
  unbounded environment. Nextest terminates ordinary tests after 20 seconds;
  measured display and storage matrices retain explicit bounded exceptions.
  Test processes also inherit a 1 GiB address-space limit, and doctests have
  a separate 60-second timeout.

- Extend host mutation oracles for applet state, protocol boundaries, display
  flows, raw-record/provider contracts, journal and counter boundaries,
  authority preservation after peer verification, and flash readback progress.
  bcdDevice `0x0AA1` → `0x0AA2`: the build
  gate requires a counter bump for inline test hooks and test helper exports;
  these hooks are compiled only by host tests, with firmware behavior preserved.

- Align the store's flash staging buffer to the flash write unit. `rsk-store`
  wrote to flash through an align-1 `[u8; _]`, which only lands 4-byte aligned
  by how the compiler happened to place the stack; the RP2350 ROM program (`and
  the vendored NOR mock`) require a word-aligned buffer. A new `FlashBuf` type
  makes the staging pointer aligned, and every buffer handed to
  `NorFlash::write` goes through it. Found by driving the storage fuzz targets
  under Miri. bcdDevice `0x0AA0` → `0x0AA1`: the build gate counts the change as
  a build change; no observable firmware behaviour change.

- Critical mutation verification: add independent ML-KEM ACVP and legacy PIN-KDF
  vectors, OpenSSL-checked ML-DSA boundary candidates, one-shot crypto fault
  probes, and live-field checks of secret destructors. Restore behavioral
  witnesses for torn grant removal and OATH authorization, and repair the
  local clientPIN budget defect injected by co-refutation.
  bcdDevice `0x0A9F` → `0x0AA0`: the build gate counts inline test probes as a build change; no
  firmware behaviour change.

- Current host-profile coverage: exercise authenticated storage v2 APIs and
  reachable parser, applet, display and test-util paths across the declared
  feature profiles. One-shot test hooks exercise rare U2F key-construction and
  PIV RSA-generation failures. bcdDevice `0x0A9E` → `0x0A9F`: the build gate
  counts the inline test hooks as a build change; no firmware behaviour change.

- Preserve legacy storage upgrades when an SDK UF2 left the RP2350-E10
  `0xEF` padding block at the end of a smaller flash chip. Accept only the exact
  256-byte suffix in an otherwise erased counter sector; expose that suffix
  as erased only to the read-only legacy counter view. Authenticated v2 reads
  and all other occupied/corrupt page refusals keep their existing meaning.
  bcdDevice `0x0A9D` → `0x0A9E`.

- Initialize blank storage and migrate readable legacy storage automatically
  during boot, without a CLI command or physical confirmation. Resume interrupted
  imports before exposing applets; existing v2 witnesses select authenticated
  recovery, and read faults or incompatible legacy page markers refuse mutation.
  The image upgrade harness asserts ready storage without issuing setup APDUs.
  bcdDevice `0x0A9C` → `0x0A9D`.

- Add authenticated storage v2 over the existing payload partition, with mirrored
  counters, exact-candidate recovery and full-value integrity before decoding.
  Lost expected records fail closed instead of becoming a first boot or an older
  CRC-valid record. Unknown media exposes attended CCID rescue setup;
  `rsk storage initialize` and `import-legacy` establish or migrate authority.
  Preserve backups before upgrading; activated stores need v2-aware firmware.
  File/value limits and partition offsets remain unchanged. The smaller mirrored
  counter area increases programming and erase costs; measured workload figures
  and remaining freshness limits are in `docs/limitations.md`.
  bcdDevice → `0x0A9C`; rsk CLI → `0.3.50`.

### Fixed

- Keep complete FIDO HID responses through temporary USB IN backpressure instead
  of silently dropping their remaining fragments after 500 ms. A fresh request,
  the active CBOR channel's CANCEL or a USB session change still reclaims a
  stalled response; cancellation retains its terminal error reply.
  `bcdDevice` 0x0BED → 0x0BEE.
- Repair CI coverage cache keys for combined profiles, use Nix's libclang for
  MC/DC, allow Nix to rename read-only directories in the mutation container,
  reserve swap for the heavy Kani solver, and allow the full condition-coverage
  storage and eight-seed Miri sweeps to finish. Record the reviewed applicability
  exceptions for the new heapless advisories in `docs/limitations.md`.
- Repair the weekly mutation sweep: cover geometry, text buffers, storage
  boundaries and cached read proofs, settings persistence and displayed units,
  PIV PIN flows, PIN title scrolling, audit event classes, wipe-failure notices,
  P-384 precomputation and keyboard reply flags; document reviewed survivors and remove
  obsolete entries. Keep generated font data under the existing regeneration
  check. Optimize host mutation builds and balance whole-file shards without
  splitting baseline counts. Scope deep-check cancellation to its branch.

- OATH keeps damaged access-code and OTP-PIN records configured. Empty or
  truncated owner records cannot reopen the applet, expose password-safe
  entries or be replaced through SET PIN. VALIDATE rejects an algorithm-only
  access code with a public empty HMAC key. bcdDevice → `0x0A9A`.

- OpenPGP boot preserves present empty verifiers, DEKs and security settings.
  Damaged UIF records require touch, malformed signature counters cannot be
  restarted, and ATTEST refuses malformed subject fields instead of certifying
  zero padding. An unrelated signature counter does not block DEC/AUT
  attestation. bcdDevice → `0x0A99`.

- PIV SELECT preserves present empty PIN, PUK, retry and private-key records.
  It cannot replace damaged owner material with factory credentials or a new
  attestation identity. Public F9 certificate repair still uses its original
  private key. bcdDevice → `0x0A98`.

- FIDO treats an existing empty security record as damaged material, rather
  than an unset PIN, seed, lock or irreversible backup marker. Unauthenticated
  SET PIN cannot replace a truncated owner verifier, seed boot cannot mint over
  an empty identity record, and a damaged backup marker keeps export closed.
  Malformed global counters cannot restart at zero, and a damaged alwaysUv
  override keeps verification required and cannot be toggled from a fallback.
  Non-empty data queries retain their existing meaning. bcdDevice → `0x0A97`.

- Storage checks the bytes programmed and the complete erased NOR window before
  accepting success. Dropped or partial mutations and failed readback propagate
  as storage failures, including during tombstones, migration and scrub. An
  uncertain write rebuilds Fs presence/capacity and invalidates derived caches;
  an incomplete scan grants no new capacity until a complete retry. Persistent
  records remain compatible. bcdDevice → `0x0A96`.

- FIDO resident credential replacement resets its signature counter after the
  replacement record commits. A power cut cannot leave the preceding credential
  with a rolled-back counter. A partially committed replacement may retain the
  preceding high counter until an owner retry; completed replacement starts at 1.
  Existing credential and counter record layouts are unchanged.
  bcdDevice → `0x0A95`.

- OpenPGP ATTEST repairs an incomplete or mismatched attestation public key and
  FC certificate from the surviving private key. Replacement retires the preceding
  FC before its new key lands, so a repeated interruption cannot make a complete
  root name another signer. Existing current and legacy key seals remain readable.
  bcdDevice → `0x0A94`.

- OpenPGP boot cleanup retries deletion of an obsolete public-reset-code DEK
  wrapper after an interruption removed its verifier first. Cleanup authenticates
  the orphan under the public default; unidentified wrappers and live reset codes
  are preserved. Existing PW1/PW3 key material keeps its format and identity.
  bcdDevice → `0x0A93`.

- OpenPGP GET DATA refuses an undersized construction buffer instead of
  panicking on an empty buffer or reporting a partially written template as
  complete. GET DATA `7A` refuses a missing, unreadable or wrong-width signature
  counter with `6581`, instead of returning an incomplete security-support
  template under `9000`. Existing three-byte records keep their format.
  bcdDevice → `0x0A91`.

- Narrow rounded display shapes use the geometric path when cached corner
  masks would overlap. One-pixel corners keep their inner halves solid.
  bcdDevice → `0x0A90`.

- PIV repairs an absent, empty, truncated or preceding-key F9 attestation
  certificate on SELECT using its existing key, and retires a stale public cache
  left by older builds. F9 recreation removes the preceding certificate before
  committing a replacement key. bcdDevice → `0x0A8F`.

- PIV retires a slot's old public-point cache before key replacement or MOVE.
  A missing source cache or refused cache refresh no longer publishes the
  preceding key's point; F9 recreation uses the same guard. bcdDevice → `0x0A8E`.

- OATH CALCULATE ALL refuses a failed credential read during its only-increasing
  preflight. A transient flash fault can no longer emit a code without first
  persisting its challenge mark. bcdDevice → `0x0A8D`.

- Image emulation detects a panic anywhere inside either core's panic handler,
  including after an instruction quantum, and names the caller before its
  return address crosses into the next function.

- Image emulation follows the firmware ELF's 2, 4, 8 or 16 MiB flash layout.
  NOR identity, upper-address reads, whole-chip erase and store-file sync use
  the same capacity, so larger builds can retain their KV partitions.

- The image emulator builds on ARM Linux: picoem's x86_64 affinity helpers
  now use the same architecture guard as its threaded runtime.
- Image PICOBOOT/MSC tests retry a refused USB/IP detach request after a
  virtual-device reboot, within the existing deadline; a live failed port
  still fails the run.

- A failed read of the current PIN verifier during a forced PIN change returns
  `CTAP2_ERR_OTHER` and leaves the change pending. It can no longer accept the
  unchanged PIN and clear the policy flag. A read-fault sweep covers the command
  before and after the fix. `bcdDevice` → `0x0A8C`.
- The FIDO2, conformance and U2F metadata statements use the exact standard
  MDS3 legal header expected by the official tool's Metadata P-36. The metadata
  drift suite rejects a different header; the self-published and rootless
  attestation limits remain documented.

### Changed

- Verification trace capture preserves full stored-record widths. Firmware
  behavior is unchanged; the build counter advances for changes within a
  production crate's gated region, as required by the existing bcd gate.
  bcdDevice → `0x0A9B`.

- Trusted-display host controls share named boot, poll, notice and wake-release
  delays with the firmware. The existing durations are unchanged.
  bcdDevice → `0x0A92`.

### Added


- A Linux MSC image runner reads BOOTSEL's FAT16 files with `usb-storage`
  active, checks coexistence with PICOBOOT and reloads a complete UF2 through
  the owned virtual block device. It verifies every payload, untouched bytes
  outside the image and OATH persistence across reboot and cold boot. The image
  USB host now serializes packets across endpoints and gives NAKing pipes a
  bounded turn, avoiding simultaneous MSC/PICOBOOT transactions. Double-buffer
  status retains both completions until the CPU acknowledges each. The picoem
  pin isolates Non-secure RCP accesses from Secure counters and salts, fixing
  intermittent BootROM faults during concurrent MSC/PICOBOOT use.
- A Linux PICOBOOT image runner exercises real `picotool` over an owned USB/IP
  device: SRAM/flash transfers, full reload/reboot, KV write refusal and
  raw/ECC OTP persistence. Transport regressions cover final-packet completion,
  BOOTSEL handover and refreshed descriptors.
- The image laboratory measures FIDO, PIV, OpenPGP and OTP command stacks and
  checks known-secret lifetimes across signing, decipher, PIN change and slot
  deletion. Host cryptographic oracles verify the results, including all eight
  FIDO signing algorithms; planted SRAM leaks exercise the residue assertions.
- The emulator workflow runs firmware-image stack, residue and power-cut
  scenarios on pull requests and nightly, retaining reports and logs.
- The image laboratory checks PIV and OpenPGP RSA-2048/3072/4096 generation on both cores,
  samples core1 through its background wind-down and scans all SRAM for factors
  of the returned public modulus, with a planted-factor control at every size.
  The tail timeout follows emulated time, with a separate host progress bound;
  inspection reports that time alongside cycle counts.

- FIDO `uvm` reports the presence and PIN factors used in signed registration
  and assertion data, preserving device-local PIN provenance across tokens and
  getNextAssertion. `pinComplexityPolicy` returns the effective policy to
  authorized registration RPs; authenticatorConfig can enable it until reset.
  Legacy PIN-policy records remain readable, and PIN changes preserve the
  policy and RP allowlist. `bcdDevice` → `0x0A8B`.
- `rsk fido pin-policy` shows or strengthens PIN length, complexity, RP access
  and the forced-change requirement (CLI 0.3.49).

- **Firmware-image emulator inspection and fault injection.** An opt-in loopback
  port measures command stacks, scans emulated SRAM and cuts power at selected
  cycles or program bytes, retaining a torn-flash snapshot before reboot. A
  standalone runner compares native/image responses, checks release upgrades,
  and falsifies residue and compatibility assertions with explicit controls.

- **OpenPGP takes Yubico's SET PIN RETRIES (INS `F2`), as a YubiKey 5.8.0 does.**
  `ykman openpgp access set-retries` sets how many tries PW1, the resetting code and
  PW3 each get; RS-Key answered it `6D00`. Under PW3 (`6982` otherwise) a body of
  exactly three bytes (`6A80` otherwise, P1 and P2 not judged) sets each PIN's
  maximum from 1 to 255 and gives it that many tries at once, unblocking a blocked
  PIN with its value kept, while a 0 leaves a PIN as it is. The resetting code's
  maximum is kept while none is set, and PUT DATA `D3` starts a new one there. The
  PINs and PW3's status are left alone, the maxima survive a power cycle, and
  TERMINATE DF + ACTIVATE FILE put back 3, 3, 3. The maxima are the record every
  path that gives a PIN its tries back already read (`EF_PW_RETRIES`, 3/3/3 on
  every card so far), so no new record, and a build before this one counts from
  the maxima set here too. The ykman suite's `test_change_pin_retries` is no longer
  a divergence. `bcdDevice` 0x0A88 → 0x0A89.

- **`tools/emu --image` serves the firmware image itself** — host only, no
  `bcdDevice` bump. The emulator ran the applet crates, so what a board runs
  around them — `main.rs`, the worker, the USB stack, the flash driver, the
  bootrom — was exercised only on a board. `rsk-emu --image <elf>` cold-boots the
  ELF through the real bootrom on picoem's RP2350 (a fork, pinned by rev in
  `tools/emu/Cargo.toml`), over models of the USB controller, OTP, the QMI and its
  NOR flash, the SHA-256 block, the TRNG, BOOTRAM and the PSM; an emulated host
  controller enumerates the image and carries the same two ports over its own
  endpoints, so `tests/emu.py` and the suites run unchanged. Over the sweep of
  `scripts/emu-suites.sh`'s sessions it passes the same 54 suites and refuses the
  same 11 as the applet backend. `--store` is the whole flash with the OTP beside
  it, `--usbip` offers the image's own descriptors, `--touch` presses BOOTSEL, and
  the flags that drive the applet backend's own state are refused by name. See
  `tools/emu/README.md`.

- **A host can ask which `authenticatorConfig` vendor commands a build serves.**
  getInfo's `vendorPrototypeConfigCommands` (`0x15`) stays empty, because Yubico's
  Android SDK fails a getInfo carrying a 64-bit id (issue #111), so the list was in
  `docs/protocol.md` alone and every host tool hardcoded it (issue #122). The new
  `authenticatorVendor` subcommand `0x0F` (`CONFIG_COMMANDS`) answers
  `{1: [vendorCommandId, …]}`: the soft-lock pair, the four PicoForge phy ids and
  the enterprise-attestation RP list. It is ungated, like the `*_STATE`
  subcommands; a build that predates it answers `0x02`.
  `bcdDevice` 0x0A7F → 0x0A80.

- **`rsk flash` checks a release image before it writes it** (`rsk` 0.3.44).
  Give it a release `.uf2` with `SHA256SUMS` and `SHA256SUMS.sigstore.json`
  from the same release beside it. It runs `cosign verify-blob` with the
  identity and issuer [supply-chain.md](docs/supply-chain.md#verifying-a-download)
  publishes, which checks the certificate and the bundle's Rekor entry, matches
  the image's sha256 to the one `SHA256SUMS` lists under its name, and runs
  `gh attestation verify` pinned to `release-build.yml` when the GitHub CLI is
  installed, saying so when it is not. Only then does it run `picotool load -v`
  and `picotool reboot`. A missing file, a missing cosign or a failed check stops
  it with nothing written. cosign and gh are run as programs, so `rsk` gains no
  dependency. `--dry-run` checks and writes nothing, and an image you built
  yourself flashes only with `--local-build`, which warns that nothing was
  checked.
- OpenPGP key attestation, as a YubiKey 5.8.0 does it. `ATTEST`
  (`80 FB <key> 00`, what `ykman openpgp keys attest` sends) writes an X.509
  certificate for a key the card generated into that key's cardholder-certificate
  occurrence, signed by an attestation key the card mints for itself: P-384,
  sealed under the DEK like every OpenPGP key, at the first boot and again at
  every reset. `GET DATA FC` returns its self-signed certificate: the root a
  verifier pins, where a YubiKey's chains to Yubico's CA. Each statement carries
  Yubico's extensions in a YubiKey's order: firmware version, serial, the key's
  touch policy, form factor, cardholder name, fingerprint, generation time, the
  signature counter (the signing key's only) and the key source. The refusals come
  in a YubiKey's order: `6982` without PW1 in mode 81, whatever else is wrong;
  `6E00` for class `00`; `6A80` for a bad P2 or a body; the touch its flag `D9`
  asks for (`6600` without it); `6A80` for a bad P1; `6985` for an empty slot or an
  imported key. Past the touch an ATTEST spends a one-shot PW1 whatever it answers,
  as a signature does. The attestation key shows where a
  YubiKey's does: DO `DE`'s `81` pair, `DA` inside `73` and in `FA`, a fourth
  entry in `C5`/`C6`/`CD` (PUT DATA `DB`/`DC`/`DD`), its touch flag `D9` (off by
  default; ATTEST asks for the touch it sets), and GENERATE's `P1 = 81` read under
  `B6 { 84 01 81 }`. A card an older build provisioned mints its attestation key
  at its first ATTEST. No host can replace the key or its certificate
  ([limitations](docs/limitations.md)).
  `bcdDevice` 0x0A06 → 0x0A07.
- **`previewSign`, experimental and off by default** — Yubico's draft WebAuthn
  extension for signing a site's own data, in the draft v4 shape python-fido2
  2.2.1 speaks (`4-SNAPSHOT-2025-08-21`), behind the `preview-sign` build
  feature. A registration that asks for ESP256-split-ARKG (COSE `-65539`) mints an
  ARKG-P256 seed beside the credential and returns its attestation object in
  `unsignedExtensionOutputs`; an assertion then signs the site's SHA-256 digest
  with a key the site derived from that seed. Nothing is stored: the signing key
  handle is the draft's example MAC encoding, so no flash record changes shape.
  Refusals come in a YubiKey 5.8.0's order, all before the touch: `flags` outside
  the draft's three (`0x2C`), then an `alg` that is not a negative integer
  (`0x11`), then no supported algorithm (`0x26`). Two deliberate deviations: the
  seed's attestation object is `none` outside enterprise attestation (below), and an
  ML-DSA credential refuses the extension (`0x26`), its response having no room
  for a second attestation object. The default image
  compiles none of it and getInfo does not advertise it
  ([the FIDO guide](docs/guides/fido2.md#previewsign-experimental-off-by-default)).
  `bcdDevice` 0x0A65 → 0x0A66. On a display build the touch that releases a
  signature asks "Sign data?" where it asked "Sign in?", since the host chose what
  it signs. `bcdDevice` 0x0A67 → 0x0A68. The two titles are literals again, where
  the display's title census reads them: refactor, no behaviour change.
  `bcdDevice` 0x0A68 → 0x0A69. A key asked for `unattended` (`flags` `0b000`) is
  made and attested so, and signs without a touch: an assertion with `up: false`
  is served with UP clear (authData flags `0x80`), as on a YubiKey 5.8.0. It was
  made `require-up`, a deviation, and answered `up: false` with `0x3B`, as a
  `require-up` key still does. `bcdDevice` 0x0A84 → 0x0A85. The seed's attestation
  object is `fmt: "none"` with an empty statement beside a packed credential, as a
  YubiKey 5.8.0 answers it; it took the credential's format, signer and chain, as
  the draft asks. Under enterprise attestation, not measured on the YubiKey, it
  still does. `bcdDevice` 0x0A85 → 0x0A86.

### Changed

- **Firmware-image emulation spends less CPU while idle.** The picoem pin
  batches empty PIO `PULL` stalls without changing clock-divider phase,
  side-set or diagnostic counters. Three idle samples per build reduced median
  host CPU use from 68.7% to 22.4% of one core on macOS arm64, with the same
  firmware ELF and GetInfo wake-up preserved. Host only; no `bcdDevice` bump.

- **The default USB identity is the allocated `1209:F1D2`** (pid.codes), replacing
  the shared test PID `1209:0001`. Firmware (`bcdDevice 0x0A8A`), the native
  emulator and its test shim agree. The opt-in ccid overlay and Linux udev rules
  recognize both IDs for existing devices. Explicit `EF_PHY` VID/PID overrides
  survive upgrades, and stored keys and credentials are unchanged. Upstream
  libccid support is still pending; use the local overlay in the meantime.

- **`rsk flash` accepts only a signature from a release built at a tag**
  (`rsk` 0.3.46). The cosign identity it checks, copied from the verify command
  in [supply-chain.md](docs/supply-chain.md#verifying-a-download), took
  `release-build.yml` at any ref of this repo (`@.*$`). Both now take a `v*` tag
  only (`@refs/tags/v.*$`), the form [releases.md](docs/releases.md#verify-a-download)
  already printed, and the two pages print the same regexp. A release run
  dispatched from a branch signed with the branch's ref, which this refuses; the
  release workflow no longer runs there (next entry). Every release published so
  far was built by a tag push, so none that verified before is refused now.

- **The release workflow runs only at the tag it releases** — CI only, no
  `bcdDevice` bump. `resolve tag` in `release-build.yml` stops a run whose ref is
  not `refs/tags/<the tag it builds>`. A run dispatched from a branch (`main`
  is the default) signed and attested with the branch's ref, which the tag-only
  identity refuses, and one dispatched from tag A with `tag: B` published B under
  A's identity. The tag push runs as before, and so does a dispatch from the tag
  itself (`gh workflow run release.yml --ref vX.Y.Z -f tag=vX.Y.Z`).
  `scripts/release_gate.py` refuses a `resolve tag` step without that test, in
  the `release manifest` row of `check-assurance.sh`. A dispatch uses the
  workflow file at the ref it starts from, and the tags published up to v0.4.11
  carry one without the test: a dispatch at one of them can still build another
  tag under the old tag's name, which the tag-only identity regexp alone accepts.
  The tag pin in the cosign step and `gh attestation verify --source-ref` refuse
  it (entries below).

- **`rsk flash` checks the build provenance at the release's own tag, and its
  cosign identity escapes the host's dot** (`rsk` 0.3.48). `gh attestation
  verify --signer-workflow` takes the workflow at any ref, so provenance from a
  run at a branch passed. `rsk flash` adds `--source-ref refs/tags/<tag>`, the
  tag read from the SBOM's name in the signed `SHA256SUMS`
  (`rs-key-<tag>-sbom.cdx.json`), and refuses a `SHA256SUMS` that names no tag
  or more than one; [supply-chain.md](docs/supply-chain.md#verifying-a-download)'s
  step 3 prints the same flag. The identity regexp matched any character in
  place of the dot in `github.com`; it is `github\.com` in `rsk flash` and on both
  pages. The issuer is pinned, so that dot let no real certificate through. A
  `gh` too old to know `--source-ref` stops it with a message to upgrade the
  GitHub CLI, rather than as a failed check.

- **`rsk flash` checks which repository's run signed `SHA256SUMS`** (`rsk`
  0.3.48). The cosign identity names `release-build.yml`, a reusable workflow
  any repository can call from its own, and a run elsewhere that called it
  signed as that same identity. Without `gh`, which pins the repository, `rsk
  flash` accepted such a signature. It now passes
  `--certificate-github-workflow-repository TheMaxMur/RS-Key`, and so do the
  verify commands on [supply-chain.md](docs/supply-chain.md#verifying-a-download)
  and [releases.md](docs/releases.md#verify-a-download). Checked with cosign
  3.1.3 on v0.4.11's own `SHA256SUMS`: it verifies, and pinned to
  `someone/RS-Key` cosign refuses it on the certificate's repository.

- **`rsk flash` checks the tag the signature was made at** (`rsk` 0.3.48). The
  identity regexp takes any `v*` tag, and a release run dispatched from an older
  tag signs a new release under that tag's name. `rsk flash` now reads the tag
  from the SBOM's name in `SHA256SUMS` before it runs cosign, which is sound
  because the signature covers that file, and passes
  `--certificate-github-workflow-ref refs/tags/<tag>`. It refuses a `SHA256SUMS`
  that names no single tag with or without `gh`, since without `gh` this is the
  only tag pin. Both pages' cosign commands print the same flag with `<tag>` to
  fill in. Checked with cosign 3.1.3 on v0.4.11's files: `refs/tags/v0.4.11`
  verifies, and `refs/tags/v0.4.10` fails on the certificate's ref.

- **OpenPGP TERMINATE DF leaves the applet terminated until ACTIVATE FILE, as on a
  YubiKey 5.8.0.** TERMINATE DF wiped the applet and put the factory state back at
  once, and ACTIVATE FILE did nothing. Now TERMINATE (PW3 verified or blocked,
  `6982` otherwise, as before) records the terminated state before it wipes, and
  every command, SELECT included, answers `6285` until ACTIVATE FILE; the state
  survives a reset and a power cycle. ACTIVATE runs the wipe again, puts the
  factory state back (`C4` = `01 7F 7F 7F 03 00 03`, PW1 `123456`, PW3
  `12345678`) and clears the state last, so a reset cut short at any point is
  either not done or still terminated, never half-wiped; running it again finishes
  it. A PW1 or PW3 verified before TERMINATE is still verified after ACTIVATE, as
  on the YubiKey, now against the factory password. ACTIVATE on an applet that is
  not terminated still answers `9000` and changes nothing. `rsk openpgp reset`,
  `ykman openpgp reset` and `gpg-card factory-reset` send ACTIVATE right after
  TERMINATE and work as before. The state is a new record, `0x10A2`, which an
  older build never reads: flashing one over a terminated applet leaves it usable,
  and flashing this build back finds it terminated again.
  `bcdDevice` 0x0A82 → 0x0A83.

- **A configuration lock now shuts the phy and LED records too.** A code set with
  `ykman config set-lock-code` guarded only the DeviceInfo record, so a host could
  still rewrite the USB identity and the LED wiring and colours of a locked key.
  While a code is set, every host write of either record is refused, a replay
  included, and nothing is stored or applied live: rescue `1C/01` and the vendor
  SET LED answer `6986`, before any touch they would ask for; the FIDO
  `CONFIG_WRITE` targets `1` and `2`, over CTAPHID and CCID, and the
  `authenticatorConfig` phy ids answer `0x30`. No code opens these records: clear
  the lock to change them. A lock set before this build shuts them from the
  upgrade on. The trusted display's own settings, the touch timeout included, stay
  open. `bcdDevice` 0x0A7B → 0x0A7C.

- **`rsk hw` and `rsk led` say when the configuration lock refused their write**
  (`rsk` 0.3.45). A device refuses a phy or LED write for its configuration lock
  with `6986` over CCID and `0x30` over the FIDO `CONFIG_WRITE`, the answers a
  locked device-config write gets, and both commands printed only that bare code.
  On either transport they now say that the lock is set, keep the device's
  answer, and name what clears it (`ykman config set-lock-code -l <code>
  --clear`). Every other answer keeps its own message.

- **Setting a configuration lock code where none is set takes a touch.** Any host
  could set one on a key that had none, as on a YubiKey, and a code its owner
  does not hold keeps every later config change behind a factory wipe. All four
  writers (CCID WRITE CONFIG, the vendor `CONFIG_WRITE`, CTAPHID `0x43` and the
  OTP keyboard's `0x15`) now ask for a touch before they arm a lock. A declined
  or timed-out one refuses the write whole and stores nothing: `6985` over CCID,
  `0x27` over `CONFIG_WRITE`, `CTAPHID_ERROR` over `0x43`, an unmoved program
  sequence over the OTP keyboard. Changing or clearing a code still takes only
  the current code, and no other write asks. `bcdDevice` 0x0A60 → 0x0A61. Over
  CTAPHID `0x43` that wait now streams UPNEEDED keepalives and a `CTAPHID_CANCEL`
  ends it, as for a CBOR command: a vendor command had neither, so a host gave up
  in silence while a later touch still armed the lock. `bcdDevice` 0x0A64 → 0x0A65.

- **`rsk otp lock-page58` burns only over a device the migration has finished.**
  A record sealed under the pre-burn key derives from the public chip serial, so
  a flash writer can plant one and the boot pass re-seals it under the fused key
  (audit run-27 #8); a later latch that closes those arms must not strand a
  record a device still holds there. Each boot's seal passes now report what
  they left behind, and the firmware refuses the page-58 burn with `6985`,
  before the touch, until that is nothing: a FIDO seed, attestation key or
  grant, the device key, a PIV, OATH or OTP record the pre-burn arm opened or
  left in the clear, a FIDO seed wrapped by a PIN set before the burn, or a
  legacy OATH OTP-PIN; a record a pass could not read counts as left. A boot
  that could not read the fused key checked nothing and holds the burn too. A
  record no key opens does not count, since no boot could ever move it. READ
  `1E/07` reports the bits, and the tool reads them
  first and names the fix (usually a replug; a PIN-wrapped seed or a legacy
  OTP-PIN moves at its next use). PIN verifiers cannot be told apart by arm and
  do not hold it back. It never burns what it would not have burnt before.
  `bcdDevice` 0x0A56 → 0x0A57; `rsk` 0.3.38.

- **`rsk otp lock-page58` now also latches the migration shut** (audit run-27
  #8). It burns `0x3D3D3D` where it burnt `0x3C3C3C`: the same lock against
  BOOTSEL, with the secure side read-only too, which still reads the keys. A boot
  that finds it opens no FIDO seed, attestation key or grant, device key, PIV
  key, or OATH or OTP record under the pre-burn key or in the clear, so a record
  planted there over BOOTSEL stays shut instead of moving under the fused key.
  Past the latch a command that cannot read the fused key opens and seals
  nothing, where it used to fall back to the chip-serial key: most refuse
  (`6400` over CCID, `CTAP1_ERR_OTHER` over CTAP) before they spend a PIN retry
  or write, a logout still answers, and the OTP applet answers as if its slots
  were empty. The burn keeps its guards:
  provisioned keys, a finished migration (READ `1E/07` = `0000`) and a touch. A
  device an older build locked works as before, and `lock-page58` run again
  burns the latch over its lock under the same guards. PIN verifiers and the
  OpenPGP DEK copies wrapped under a PIN keep their pre-burn arm
  ([limitations](docs/limitations.md)).
  `bcdDevice` 0x0A66 → 0x0A67; `rsk` 0.3.40.

- **A wrong OpenPGP password answers `6982`, as a YubiKey 5.8.0 does**, in
  VERIFY, CHANGE REFERENCE DATA and a RESET RETRY COUNTER with the reset code.
  It was `63Cx` with the tries left, which is what OpenPGP 3.4 §7.2.2 says, but
  yubikit reads only `6982` as a wrong PIN, so ykman met one with a raw APDU error
  instead of its wrong-PIN message. The tries left stay on the empty VERIFY, which still
  answers `63Cx`, and the attempt that blocks a reference still answers `6983`.
  A card suite written to the specification now diverges where a YubiKey does,
  and says so in tests/third_party.py. `bcdDevice` 0x0A50 → 0x0A51.

- PIV GENERATE writes no certificate, from the host or the panel, as a YubiKey
  5.8.0's writes none. RS-Key wrote a self-signed one into the slot's certificate
  object for every key but X25519, so a slot showed a certificate the host never
  asked for, and a key-management key's said `digitalSignature`. Make the
  certificate as on a YubiKey: `ykman piv certificates generate`, or import one a
  CA issued. A certificate already in a slot, one an older build wrote included,
  stays through a new GENERATE, as on a YubiKey: replace it with the new key's.
  This replaces the 0x09FD and 0x0A02 rules below, under which GENERATE replaced
  the certificate of the key it replaced. A key with no certificate is one OpenSC
  and the OS certificate stores do not list, on a YubiKey too, so a key the panel
  generates needs its certificate from a host with the management key. GENERATE
  also drops the slot's metadata head before it writes the key, as IMPORT does: a
  head it cannot read now refuses with nothing written, where the new key was
  written and left under the old key's PIN and touch policies.
  `bcdDevice` 0x0A14 → 0x0A15.

### Fixed

- The image backend advances the ROM's watchdog countdown at its normal
  1 MHz tick rate, so a delayed `picotool reboot` can reset the virtual chip.
- **Firmware-image reboots advance the emulated entropy stream.** Reusing the
  same TRNG seed and counter could recreate a deleted FIDO seed when two resets
  booted a PIN-wrapped store, leaving a non-resident credential usable. Cold and
  warm reboots now derive a new stream while seeded runs remain reproducible.
  The reset wire test checks that a working credential becomes unavailable.
  Host only; no firmware change or `bcdDevice` bump.

- **`rsk openpgp reset` blocks a PIN however many tries it has** (`rsk` 0.3.47).
  It sent five wrong VERIFYs per PIN, enough for the factory three but not for a
  PIN that SET PIN RETRIES gave more, and TERMINATE DF then refused the reset, as
  it refused `rsk offboard`'s OpenPGP wipe. It now sends wrong VERIFYs until the
  card answers `6983`, up to 255, a byte's worth, and stops at the first.

- **A U2F registration over an org attestation key the flash could not read is
  retried, not attested by the device key.** U2F REGISTER read the org key as
  absent whether it was absent, unreadable or would not open on this device, so
  one faulted read on an org-provisioned key gave the registration the device's
  own certificate in place of the organisation's batch attestation, for the life
  of that registration. A read the flash failed now answers `6581`
  (`MEMORY_FAILURE`), what U2F answers for an unreadable signature counter, and
  the host retries it. A key that will not open here, and no key at all, still
  give the device certificate. makeCredential's enterprise attestation has held
  this rule since 0x0A79. `bcdDevice` 0x0A87 → 0x0A88.

- **A U2F registration asserted over CTAP2 counts on the U2F counter, as on a
  YubiKey 5.8.0.** A site that moved from U2F to WebAuthn logs its old
  registrations in with the `appid` extension, a CTAP2 getAssertion whose rpId is
  the AppID. RS-Key reported signCount 0 there while U2F AUTHENTICATE went on
  advancing its own counter, so the site saw the counter fall back to 0, the sign
  of a cloned key. The YubiKey reports one rising counter for the credential on
  both paths (measured: 1, 4, 7, 11 across AUTHENTICATE, CTAP2 with `up: false`,
  CTAP2 with `up: true`, AUTHENTICATE). RS-Key now reports and advances U2F's
  counter on the CTAP2 path too, `up: false` included, in steps of one, and stores
  it before anything is signed; a counter the flash will not serve fails the
  assertion (`CTAP1_ERR_OTHER`), as it fails U2F AUTHENTICATE. Other non-resident
  credentials still report 0. `bcdDevice` 0x0A86 → 0x0A87.

- **A command whose lengths fit no ISO 7816-4 case is `6700`, as on a YubiKey
  5.8.0.** RS-Key ignored bytes past the `Le`: `00 A4 04 00 07 <OATH AID> 00 AA`
  selected OATH, and an extended `Le` followed by one more byte read the whole DO.
  The YubiKey answers both `6700` before any application sees the command
  (measured over raw USB). A byte past the `Le`, short or extended, is now `6700`
  over CCID and to the vendor applet over CTAPHID alike, and the selection, an open
  chain and a held tail stay as they were. Two shapes outside the standard are
  read as the YubiKey reads them: `00 xx` is the extended `Le` `00xx` (so `00 00`
  is 65536 now, not 256; that one is unmeasured), and an extended `Le` followed by
  two more bytes is a case 4 with `Lc` 0. U2F over CTAPHID keeps its own framing.
  `bcdDevice` 0x0A83 → 0x0A84.

- **OpenPGP GET CHALLENGE serves a whole frame.** It stopped at 1024 random bytes,
  the size of the applet's scratch, which DO `C0` announced as its maximum. It now
  serves up to 3060, one response APDU less its status word, the most one CCID
  frame carries back, generated straight into the response; `C0` bytes 3–4
  announce exactly that, and the rest of `C0` is unchanged. An `Le` past it is
  still `6700`. `bcdDevice` 0x0A81 → 0x0A82.

- **OpenPGP's historical bytes (DO `5F52`) are a YubiKey 5.8.0's.** GET DATA `5F52`,
  and the copy inside `6E`, answered `00 31 84 73 80 01 C0 05 90 00`, the bytes of
  pico-openpgp, which this applet came from. They answer the YubiKey's
  `00 73 00 00 E0 05 90 00` now. The vendored openpgp-card suite accepts those only
  from a card it knows is a YubiKey, so its `test_historical_bytes` is listed as a
  divergence. `bcdDevice` 0x0A80 → 0x0A81.

- **The TenStar RP2350-USB preset takes user presence from its BOOT button.**
  `BOARD=tenstar-usb` read presence from a GPIO button on pin 15, and pressing the
  board's BOOT button did nothing, so a registration waited for a touch it could
  never get (issue #125). The preset now uses BOOTSEL, as the default image does;
  the reporter's build with `PRESENCE_PIN=bootsel` completed a passkey
  registration on Windows 11. Not verified on a board here. A build that sets
  `PRESENCE_PIN` explicitly is unchanged. `bcdDevice` 0x0A7E → 0x0A7F.

- **The DRBG is never seeded from an all-zero TRNG block.** The RP2350's TRNG
  presents no result when a health check fails and its result registers then read
  zero; the firmware took the 48-byte boot seed, and each 32-byte reseed, as they
  came, so a part that ever flagged zeroed registers valid would have seeded the
  DRBG from a constant and every key after it with it. Each draw is now checked
  block by block (the TRNG's 24-byte block): one holding an all-zero block is drawn
  again, three draws in all. At boot the board then halts before USB attach, the
  seed and the dead stack wiped (nothing else holds a secret yet), so the key never
  enumerates and a replug retries. At a reseed (every 64 KiB of DRBG output) the
  operation in flight is served by the DRBG as its checked seeds left it, and the
  key then reboots through the RAM scrub every requested reboot runs; the boot after
  it draws its seed afresh and halts there if the TRNG is still dead. Nothing
  changes on a working TRNG, which answers an all-zero block with probability
  2^-192. `bcdDevice` 0x0A7D → 0x0A7E.

- **A page-58 latch a power cut tore can be completed.** `rsk otp lock-page58`
  burns `3D3D3D` into the lock row, and a burn cut short leaves some of those bits
  and not others. The firmware took any row but blank, `3C3C3C` or `3D3D3D` as
  foreign and refused it for good, so the latch could never close. A row whose
  every set bit is the latch's now takes the burn, under a first …212152 tokens truncated… `0x0816`.
- **credMgmt enumeration and makeCredential are much faster on a full store: the
  occupied-slot map is read from the in-RAM present index instead of scanning
  flash.** `slot_map` — run on every getCredsMetadata / enumerateRPs /
  enumerateCredentials / getNext and on every makeCredential (dedup + free-slot) —
  walked the whole flash partition each call (~84 ms on a 256-passkey device), so
  listing every credential paid it ~289 times (~24 s of a measured ~34 s walk) and
  each registration re-paid it (~336 → 480 ms as the store filled). `Fs` already
  keeps an authoritative in-RAM present index (seeded at boot by `scan`, kept live
  by every put/delete), so `slot_map` now reads occupancy from it in sub-ms with no
  flash scan and no new state — occupancy-equivalent to the old `for_each_key` pass
  (same torn-migration under-count semantics). The FIDO HID poll interval is also
  tightened 5 ms → 1 ms so a multi-frame enumerate/assertion response drains faster.
  No wire or on-flash change. bcdDevice → `0x0814`.
- **credMgmt enumeration is O(n), not O(n²): getNextRP / getNextCredential resume
  from a slot cursor instead of re-scanning from slot 0.** With the per-call flash
  scan removed (above), the remaining full-walk cost was each getNext re-reading the
  store from the first slot to the N-th match — quadratic in the credential count.
  `CredMgmtState` now carries a per-enumeration slot cursor (separate cursors for the
  RP and credential walks, each reset by its Begin and advanced by each getNext), so a
  getNext reads only the gap to the next match. On a full 256-passkey device the warm
  per-credential enumeration cost flattens (~10 ms, matching a hardware YubiKey)
  instead of climbing with slot position. No wire change; enumerate output is
  byte-identical. bcdDevice → `0x0815`.
- **OATH LIST / CALCULATE ALL now page through a full store instead of silently
  truncating.** A device holding many accounts (up to the 255 the applet stores)
  built each enumeration response into a single ~2 KiB CCID frame and stopped when
  it filled, returning `9000` — so `ykman oath accounts list` / Yubico
  Authenticator saw only the ~135 (LIST) / ~94 (CALCULATE ALL) that fit, and the
  rest were invisible even though stored and individually usable (HW-found on a
  255-account fill). LIST (`0xA1`) and CALCULATE ALL (`0xA4`) now implement the
  YubiKey-OATH `61xx` + SEND REMAINING (`0xA5`) chaining they had stubbed out: when
  a frame fills they return `61 00` and resume the sorted-credential sweep on the
  next `0xA5`, so every account surfaces. ykman / Yubico Authenticator already speak
  this and need no change; a host that ignores `0xA5` still gets the first frame
  exactly as before (no regression). bcdDevice → `0x0813`.
- **getAssertion no longer wedges the device after the capacity bump.** The
  credential-key builder (`CredKey::from_raw`) and signer (`CredKey::sign`) folded
  the lattice (ML-DSA) key-expansion / streaming-sign frames — ~106 KiB and ~50 KiB —
  into their own stack frames, so **every** assertion, including a P-256 one that
  never touches ML-DSA, reserved that ~106 KiB on the worker stack. With the capacity
  bump's extra ~16 KiB of static RAM shrinking that stack, a getAssertion overflowed
  it into the adjacent USB/IRQ wakers and hung the device hard (still USB-enumerated
  but unresponsive on HID and CCID, recoverable only by replug). The ML-DSA build/sign
  arms are moved behind `#[inline(never)]` helpers so their large frames stay off the
  EC path; a P-256 getAssertion's builder/signer frames are now negligible.
  HW-verified on the full capacity build. bcdDevice → `0x0812`.
- **PIV GET METADATA is faster: a key slot's public point is now cached in its
  metadata record** instead of being recomputed on every probe. `ykman piv info`
  and the Yubico Authenticator read `GET METADATA` (INS 0xF7) for every slot, and
  for a populated EC slot that recomputed the public key (`d·G`, ~tens of ms in
  software) every time. Key generation and import already derive that point, so
  the slot's metadata record now carries it (appended after `[algo, pin policy,
  touch policy, origin]`) and GET METADATA emits it directly. RSA slots are
  unchanged (their modulus rebuild is cheap). Keys generated by earlier firmware
  keep working and derive the point on the fly (the bare record has no trailer).
  The cached point is **best-effort**: the shared `EF_META` store reserves room for
  every slot's essential 4-byte head, so when it is near full (many populated EC
  slots) a new key stores just the head and GET METADATA derives its point on the
  fly — provisioning never fails or leaves a key without metadata because of the
  cache, and `EF_META` stays bounded regardless of how many slots are used.
  bcdDevice → `0x0810`.
- **Passkey enumeration is much faster: the credential's public key is now cached
  in its resident record** instead of being recomputed on every
  `authenticatorCredentialManagement` enumerate call. On this MCU a software
  P-256 public-key derivation (`d·G`) costs ~150–250 ms, so listing passkeys — as
  the Yubico Authenticator "Passkeys" tab does — spent that per credential every
  time (a measured ~1.2 s for four passkeys). makeCredential already computes the
  point for authData, so the record now carries it (a length-prefixed trailer on
  a new **v3** resident record) and enumeration emits it directly, dropping the
  per-credential cost to a flash read. The one-time clientPIN unlock (an ECDH, not
  cacheable) is unchanged. Records already on a device (v1/v2) keep deriving on
  the fly and stay byte-for-byte compatible; passkeys created by this firmware get
  the cache. EC curves (P-256/384/521, secp256k1, Ed25519) are cached; the lattice
  schemes derive as before (their public keys exceed the record). bcdDevice → `0x080E`.

## [0.3.5] — 2026-07-14

### Changed

- **`makeCredential` now ships `fmt:"none"` attestation by default**, fixing
  `ssh-keygen -t ed25519-sk` enrollment on Windows / OpenSSH 10.0p2 (issue #26).
  RS-Key previously returned packed **self**-attestation, so an Ed25519 credential
  carried an Ed25519 self-attestation signature. libfido2's
  `fido_cred_verify_self` rejected it with `FIDO_ERR_INVALID_SIG` on the reporter's
  Windows box, so the enroll aborted with "Key enrollment failed: invalid format"
  (ES256 self-att verified fine on the same path, so `ecdsa-sk` worked; a genuine
  YubiKey uses basic ES256 x5c attestation and never reaches that verify). Self-attestation conveys no trust beyond
  "none" (WebAuthn §6.5.2), so shipping "none" loses nothing and is more private.
  An explicitly-requested **enterprise** attestation still emits its full x5c
  statement, and the `fido-conformance` profile keeps packed self-attestation (its
  MakeCredential tests cryptographically verify it). `getInfo.attestationFormats`
  is now `["none","packed"]`. Firmware `bcdDevice` `0x080C` → `0x080D`.

### Fixed

- **A wrong PIN in `rsk fido set-pin` / `list-passkeys` now prints a clean error,
  not a Python traceback.** python-fido2 raises `CtapError` when the device
  rejects a clientPIN operation; `change_pin`, `set_pin` and `get_pin_token` left
  it uncaught, so mistyping the current PIN while changing it dumped a stack trace
  instead of "wrong PIN". These now map the CTAP 2.1 §6.5.5 status to an operator
  message — a wrong PIN reports how many attempts remain before it blocks, and the
  blocked / auth-blocked / policy statuses get actionable text — via a shared
  `common.die_ctap_pin_error`. `rsk` `0.3.10` → `0.3.11`; host-only, no firmware
  change.
- **`rsk` now finds the FIDO HID on Linux hosts where hidapi doesn't report a
  usage page (issue #28).** `ctaphid.find()` matched a device solely by its HID
  `usage_page == 0xF1D0`, but some Linux `hidapi` builds (the libusb backend, and
  older hidraw) enumerate the device with `usage_page` left `0`, so `rsk status`
  (and every command behind it) reported `FIDO HID : not found` even with the key
  plugged in. It now keeps the `usage_page` fast path and, when that field is
  unset, confirms the FIDO usage page straight from each device's report
  descriptor — VID/PID-agnostic, so it works for every build (the default
  `0x1209:0x0001` identity and each `VIDPID` preset), unlike hard-coding a single
  vendor's VID/PID. `rsk` `0.3.9` → `0.3.10`; host-only, no firmware change.
- **New passkey registration no longer hangs on the touch after a PIN is set.**
  A zero-length `pinUvAuthParam` is the CTAP 2.1 §6.1.2 / §6.2.2 step-1 selection
  probe: the authenticator takes a device-selection touch and then reports the PIN
  state through the returned error. With a PIN configured it must return
  `CTAP2_ERR_PIN_INVALID` (0x31) — the code a platform managing device selection
  (Chrome) reads to advance from that touch to PIN entry. `makeCredential` and
  `getAssertion` returned `CTAP2_ERR_PIN_AUTH_INVALID` (0x33) instead, so once a
  PIN was set a fresh registration showed "press the button" and the press never
  advanced (the no-PIN `PIN_NOT_SET` code was already correct, which is why
  registering *before* setting a PIN worked). Both now return `PIN_INVALID`.
  Firmware `bcdDevice` `0x080B` → `0x080C`.

### Security

- **A counterfeit FIDO device can no longer inject terminal escapes through the
  clientPIN retry count.** The wrong-PIN message added above reads the remaining
  attempts from python-fido2's `get_pin_retries()`, which returns the device's
  CBOR-encoded value without type-checking it. A hostile authenticator could
  return that field as a text string of ANSI/OSC/bidi escapes instead of an
  integer, and `pin_error_message` embedded it into the `error:` line that `die()`
  prints to the terminal **without** the CLI's `sanitize()` filter — an operator
  running `rsk fido set-pin`/`list-passkeys` with a wrong PIN against the device
  would get those escapes interpreted (window-title spoof, OSC-52 clipboard write,
  Trojan-Source bidi). The retry count is now embedded only when it is really an
  `int`; anything else falls back to a plain `wrong PIN`. LOW (needs a malicious
  device + a wrong-PIN attempt); same class as the run-11/12 host-tooling escapes.
  Found by security-audit run-18. `rsk` `0.3.11` → `0.3.12`; host-only, no firmware
  change.

## [0.3.4] — 2026-07-12

### Fixed

- **OpenPGP decrypt no longer breaks after a `VERIFY` of both PW1 modes (issue
  #25).** `gpg`/`scdaemon` verifies one PIN entry into both PW1 modes
  back-to-back — mode `82` (DECIPHER/INTERNAL AUTH) then mode `81` (signing) —
  before a decrypt. `check_pin` cleared **both** PW1 latches on every successful
  verify and re-raised only the current one, so the trailing mode-`81` verify
  silently dropped the mode-`82` authorization the next `PSO:DECIPHER` needs,
  which then returned `6982` and surfaced to the user as `Bad PIN` with the
  correct PIN (typically after a replug, once `scdaemon` re-ran the full verify
  sequence). PW1.81, PW1.82 and PW3 are now treated as the independent access
  latches the card spec requires — a successful `VERIFY` raises only its own.
  Session-only state; no wire or on-flash format change. Firmware `bcdDevice`
  → `0x0809`.
- **A `put` past the dynamic-file cap no longer strands its value on flash.** A
  new runtime file (e.g. a resident credential) written once the dynamic set is
  full committed its bytes to flash *before* the cap check rejected it, so the
  caller saw `NoMemory` while the value stayed on flash — readable yet
  unregistered, and re-dropped by every reboot rescan at the same cap. The cap
  is now enforced before the write, so an over-cap `put` fails atomically and
  leaves no trace. Latent (it needs 256 dynamic files to trigger); no wire or
  on-flash format change. Firmware `bcdDevice` → `0x07FD`.
- **OpenPGP `PUT DATA` for the PW-status DO (`C4`) can no longer overwrite the
  PIN retry counters.** `put_pw_status` capped the copy at the full 7-byte
  record, so a ≥5-byte field wrote host bytes over the live PW1/RC/PW3 retry
  counters — its own doc comment says they are preserved; they were not. A host
  (malicious or a buggy 7-byte read-modify-write) could zero them and block
  every PIN across a power cycle, recoverable only by a key-destroying
  `TERMINATE DF`. The copy is now capped at the writable prefix (flag + the
  three max-length bytes); the retry counters are read-only. PW3-gated, so no
  privilege change. Firmware `bcdDevice` → `0x07FE`.
- **PIV `MOVE KEY` onto a key's own slot (`p1 == p2`) no longer destroys it.**
  A self-move wrote the sealed key/cert/metadata back into the slot and then
  unconditionally deleted the *source* — the same slot — leaving it empty while
  returning `0x9000`, silently erasing the (possibly only) key. Same-slot moves
  are now rejected with `INCORRECT_P1P2` before any write, matching real
  hardware. Management-key-gated, so no privilege change. Firmware `bcdDevice`
  → `0x07FF`.
- **OpenPGP empty-data `VERIFY` in PW2 mode (`P2=0x82`) reports PW1's retries
  again.** The `EF_RC → EF_PW1` remap was gated on a non-empty data field, so a
  status query (`00 20 00 82 00`) probed the reset-code EF instead of the shared
  PW1 verifier — answering `6A88`, or a spurious `PIN_BLOCKED` when a reset code
  was configured and blocked. The remap now applies to the status query too.
  Firmware `bcdDevice` → `0x0800`.
- **FIDO `getAssertion` no longer over-reports `numberOfCredentials`.** With more
  than `MAX_ASSERTION_CREDS` (16) discoverable credentials for one RP, the count
  reported the full match total while the `getNextAssertion` queue caps at 16, so
  a platform was told to fetch more than the device could serve and hit a
  premature `NOT_ALLOWED`. The count is now clamped to the servable queue size.
  Firmware `bcdDevice` → `0x0801`.
- **FIDO `getAssertion` binds an unscoped `pinUvAuthToken` to the request rpId on
  first use (CTAP 2.1 §6.2.2).** A token minted without an rpId (legacy
  `getPinToken`, or `0x09` with `ga` permission and no rpId) was reusable across
  arbitrary RPs for its whole lifetime — `makeCredential` bound it but
  `getAssertion` did not. It now binds on first use, so a later cross-RP
  assertion fails `PinAuthInvalid`. Firmware `bcdDevice` → `0x0802`.
- **CCID `XfrBlock` responses can no longer be silently truncated.** The applet
  response buffer (`RESP_CAP`) was sized to the full 2048-byte CCID message
  rather than its 2038-byte payload budget (message − 10-byte header), so a large
  response (e.g. a long OATH `LIST`) overran one frame and `run_xfr` dropped the
  trailing bytes including the status word. The buffer now matches the frame
  payload budget. Firmware `bcdDevice` → `0x0803`.
- **RSA keygen ignores a stale core1 prime when it did not engage the second
  core.** When the core1 entry gate timed out (`engaged=false`), the search still
  drained core1's find slots, which could hold a prime from the *previous*
  (possibly different-size) keygen — combining it would yield a malformed modulus
  with a weak factor. The search now consumes core1's finds only when it actually
  engaged core1 this keygen; stale finds are scrubbed at wind-down. Astronomically
  rare, but a real undefended race. Firmware `bcdDevice` → `0x0804`.
- **LED breathing effect no longer flickers dark at its peak.** `effect_vapor`
  divided the falling ramp by `period/2` (floor) over `half+1` steps, so for an
  odd `speed` the brightness could exceed `peak` at the apex and wrap to a dark
  value through the `u8` cast. The value is clamped to `peak` before the cast.
  Firmware `bcdDevice` → `0x0805`.
- **`updateUserInformation` no longer breaks a passkey by rotating its keys.**
  Editing a resident credential's user name (CTAP2.1 `authenticatorCredential
  Management` 0x07) reseals the credential box with a fresh IV. The signing key,
  hmac-secret and largeBlobKey were all derived from that box, so they rotated on
  every update — the relying party's stored public key stopped verifying and the
  passkey was effectively bricked. New resident credentials now stamp a **v2
  version byte** into their 42-byte resident id (a reserved header byte, outside
  the id's HMAC chain) and derive those three keys from the **stable** id instead
  of the box, so they survive the reseal. The credential id itself was already
  preserved; this extends that stability to the keys. Forward-compatible: resident
  credentials from older firmware carry an implicit v1 marker and keep deriving
  from the box, so an already-provisioned device is unaffected. No box or
  on-flash format change. Firmware `bcdDevice` → `0x0806`.
- **PIV `SET PIN RETRIES` (INS `0xFA`) now requires the PIN, not just the
  management key.** The handler gated only on the management key, then reset the
  PIN and PUK to their public defaults ("123456" / "12345678"). Because the
  default management key is public and the `9B` slot is touch-`NEVER`, a host
  that authenticated it could reset an *unknown* cardholder PIN without knowing
  it — locking the legitimate user out, and (for a touch-`NEVER` key slot) using
  their PIN-protected keys after verifying the now-default PIN. It now demands
  the current PIN as well, matching YubiKey's `set-pin-retries`. Reachable only
  by an already-management-authenticated caller, so no new privilege for a
  legitimate admin. Firmware `bcdDevice` → `0x0807`.
- **FIDO vendor `AUDIT_READ` (`0x41 / 0x07`) now requires a touch on a device
  with no PIN.** With no clientPIN the PIN gate is a no-op, so any local process
  could export the tamper-evident journal, whose per-entry `detail` is a 64-bit
  `rpIdHash` prefix — short enough to dictionary-match back to the relying
  parties a no-PIN device had been used with (the entries are only weakly
  pseudonymous, not anonymous). A physical touch is now required in that case,
  matching the sibling `AUDIT_CHECKPOINT`; a PIN-backed device is unchanged.
  Privacy hardening — no key material is exposed. The `rsk` CLI (`0.3.9`) and TUI
  (`0.2.9`) clients now prompt for that touch and map its denial. Firmware
  `bcdDevice` → `0x0808`.

### Security

- **Dual-core RSA keygen rejects a wrong-size prime at the inter-core handoff.**
  `RsaKeygen::offer_le` — the byte-transport entry the core0 drain feeds core1's
  finds through — converted whatever length it was handed, so a stale prime from
  a prior different-size keygen would have corrupted the assembled modulus. The
  mailbox is scrubbed on engage and keygens are serialized on the worker, so this
  never fires today; the length check is a belt-and-suspenders backstop that fails
  a mismatched find closed even if a future refactor reopened the handoff window.
  Defense-in-depth (found in the run-16 audit); no wire or on-flash format change.
  Firmware `bcdDevice` → `0x080B`.
- **PIV `GENERAL AUTHENTICATE` rejects a key slot with a truncated metadata
  record.** The handler read the PIN- and touch-policy bytes without checking the
  meta record was at least the 3-byte `[algo, pin, touch]` header, unlike
  `info::read_slot`; a sub-header record would have read policy from the zero-fill
  and skipped the touch gate. Every metadata writer emits ≥ 3 bytes, so no slot
  can reach this state — the guard is a defense-in-depth backstop (found in the
  run-16 audit) matching the sibling reader. No wire or on-flash format change.
  Firmware `bcdDevice` → `0x080A`.

### Changed

- **`rsk` CLI and `rsk-tui` harden their handling of device-controlled data.** A
  counterfeit or malfunctioning USB device that returned non-string/absent
  getInfo fields (`versions`, `aaguid`, `clientPin`) or a malformed soft-lock
  state could crash `rsk status` / `rsk inventory list` / `rsk lock` with an
  uncaught `TypeError`, or inject ANSI/OSC/bidi escapes into the operator's
  terminal via unsanitized `clientPin`/lock-state strings; `rsk-tui --json` left
  DEL/C1/bidi bytes unescaped. All device-controlled display values now route
  through the shared sanitizer or a type-guarded join, bool-coerced where
  appropriate, and the TUI `--json` writer escapes every control and non-ASCII
  char. Host-only (`rsk` `0.3.8`, `rsk-tui` `0.2.8`); no firmware change.

## [0.3.3] — 2026-07-10

### Added

- **ML-DSA-65 (FIPS 204, COSE `-49`) FIDO credentials.** A second post-quantum
  signature set alongside ML-DSA-44, negotiable via `pubKeyCredParams` and — like
  -44 — advertised in getInfo only under the `advertise-pqc` build; under
  `PREFER_PQC` it outranks -44. It is backed by a new in-tree, stack-optimized
  ML-DSA implementation (`crates/rsk-mldsa`, `no_std`/no-alloc, no `unsafe`) that
  **streams the FIPS 204 matrix A** on the fly instead of materializing it, so
  keygen+signing fit the RP2350's ~222 KiB main stack (~84 KiB host floor) where
  the by-value `fips204` crate's -65 (~192 KiB) overflowed it — the reason -65
  was previously dropped. ML-DSA-44 signing runs on the same crate too, and the
  `fips204` dependency has been dropped from the tree entirely. The
  implementation is checked byte-for-byte against NIST ACVP KATs (both parameter
  sets) with Kani proofs over the reductions and rounding. ML-DSA-87 (`-50`)
  remains unsupported (its response overruns `maxMsgSize`). Firmware
  `bcdDevice` → `0x07FB`.

### Security

- **CHANGE REFERENCE DATA no longer half-writes the OpenPGP reset code, and
  CTAPHID drops short reads (audit run-14 hardening).** `INS 0x24` with
  `P2=0x82` (the resetting code) verified the current RC and rewrote its verifier
  *before* the command's own `P2` check rejected it, desyncing the RC verifier
  from the `EF_DEK_RC` seal it unlocks — a self-inflicted, admin-recoverable
  state (the caller already needs the current RC), now closed by rejecting the
  unsupported `P2` before any write. Separately, the CTAPHID frame loop now
  requires a full 64-byte report instead of accepting `≥5`-byte short reads,
  whose stale buffer tail would otherwise be parsed as payload. Neither was
  exploitable; both were non-findings the run-14 audit flagged for hardening.
  Firmware `bcdDevice` → `0x07FC`.

- **Host tools neutralise terminal escapes from a counterfeit device on every
  path.** The earlier escape hardening reached only `rsk-tui --once`, and even
  there stripped only C0/C1 controls. The Python `rsk` CLI had no sanitizer at
  all, so a hostile device's USB product descriptor, getInfo `versions`, or a
  resident credential's rpId / `user.name` could inject ANSI/OSC sequences
  (screen repaint to forge a "genuine device" banner, `OSC 0` window-title,
  `OSC 52` clipboard write) into the operator's terminal on `rsk inventory` /
  `rsk status` / `rsk fido list-passkeys`. And the TUI's `char::is_control()`
  filter let Unicode bidi/format overrides (U+202E and the isolates) through,
  leaving a Trojan-Source reordering of the printed identity line. Both tools now
  route every device-controlled string through a shared sanitizer that maps C0/C1
  controls **and** Cf bidi/format characters to U+FFFD. Terminal-display integrity
  only — no device secret, PIN, or presence is involved. (`tools/rsk` 0.3.7,
  `tools/tui` 0.2.7)
- **Trusted display: the passkey manager keeps the registrable-domain suffix on
  every screen.** The earlier anti-phishing fix reached only the getAssertion/
  add-passkey ceremonies and the Confirm-Delete card; the passkey **list** row and
  the **service-detail title** still head-truncated an over-long relying-party id,
  hiding the real domain behind the ellipsis on the very screens used to review and
  delete credentials. They now head-ellipsize (`...registrable.domain`) when showing
  the rpId — a look-alike such as `accounts.google.com.attacker.com` can no longer
  read as a legitimate Google passkey. A user-set device-local nickname still keeps
  its head. bcdDevice `0x07F7` → `0x07F8`.
- **`rsk` / `rsk-tui` can no longer be hung or crashed by a hostile device.** The
  earlier host-tooling hardening bounded only the withheld-continuation-frame case;
  a malicious device could still (a) stream `CTAPHID_KEEPALIVE` frames forever to
  hang `rsk` and freeze the synchronous TUI, (b) send short continuation frames that
  made no progress, (c) return over-nested or non-UTF-8 CBOR to crash the decoder,
  (d) answer `rsk hw --transport fido`'s `CONFIG_READ` with a non-byte value to
  crash it, and (e) embed terminal escape sequences in getInfo/identity text that
  `rsk-tui --once` printed raw. The keepalive waits are now deadline-bounded, the
  CBOR decoder is depth- and UTF-8-hardened, the PHY `CONFIG_READ` path validates
  the value type (matching the LED path), and `--once` strips control bytes from
  device-controlled strings. (`tools/rsk` 0.3.6, `tools/tui` 0.2.6)
- **OpenPGP: the resetting code is no longer pre-set to the public default
  `12345678`.** Initialisation seeded the reset code (`EF_RC`) to the well-known
  admin default with an active retry counter, so an unauthenticated host could
  `RESET RETRY COUNTER` (P1=0) with `"12345678" || new-PW1` to reset the user PIN
  and then sign/decrypt with the victim's OpenPGP keys. The reset code now ships
  **deactivated** (per OpenPGP Card 3.4 §4.3.4) and is enabled only when an admin
  sets a real code via `PUT DATA 0xD3`; boot also neutralises any already-
  provisioned card still carrying the default reset code.
- **OATH: `VALIDATE` no longer fails open on an unreadable access code.** A stored
  access code longer than the read buffer made `seal_read` fail and (previously)
  unlocked the applet without the code. Reading a present-but-unreadable code now
  keeps the applet **locked**, and `SET CODE` bounds the code length.
- **OATH: `VERIFY CODE` now honours a credential's touch flag.** A touch-required
  primary HOTP credential could be exercised as a presence-free code-guessing
  oracle; `VERIFY CODE` now requests the same physical press as `CALCULATE`.
- **U2F: a `credProtect=userVerificationRequired` credential is refused on the
  U2F authenticate path**, which performs no user verification — only CTAP2
  `getAssertion` (with a PIN/UV) may exercise such a credential. Level 1/2
  credentials are unaffected.
- **Secure-PIN entry (trusted display): the on-pad PIN can no longer be diverted
  into an attacker-chosen command.** The CCID `PC_to_RDR_Secure` VERIFY template's
  class byte is now forced to `0x00` instead of copied from the host, so a host
  cannot set the ISO 7816-4 command-chaining bit to make the dispatcher buffer the
  typed PIN as a chain segment; the secure path also resets any incoming chaining
  state before dispatch.
- **Seed-moving vendor commands now name themselves on the trusted display.**
  `BACKUP_EXPORT` / `BACKUP_LOAD` and attestation import/clear were all approved
  behind a generic "Vendor config?" prompt; the master-seed export now reads
  "Export secret seed to host?" so a host cannot phish the approval for a full
  identity export behind a benign-looking touch.
- **OpenPGP GET DATA no longer over-reads the scratch buffer** for the fingerprint,
  CA-fingerprint and timestamp DOs: a present-but-short slot is zero-padded to its
  fixed width, so the DO's declared length matches what was written and no stale
  bytes from a prior command leak to an unauthenticated reader.
- **The trusted-display sign-in and add-passkey ceremonies now keep the
  registrable-domain suffix of an over-long relying-party id visible** instead of
  truncating it head-first. A relying party id is kept from the tail
  (`Label::clamp_domain`) and head-ellipsized (`...registrable.domain`), so a
  look-alike such as `accounts.google.com.attacker.com` can no longer hide the real
  domain behind the ellipsis while showing trusted-looking bait in the prefix.
- **The on-device passkey manager applies the same domain-suffix rule.** The
  earlier fix reached only the host-driven ceremonies; the passkey list, service
  detail and the destructive Confirm-Delete card still truncated the relying-party
  id head-first. They now keep the registrable-domain suffix
  (`Label::clamp_domain` + suffix-ellipsis), so a look-alike passkey cannot
  impersonate a service on the screen used to review and delete credentials.

### Fixed

- **A crafted phy record can no longer permanently brick USB.** The boot interface
  guard now falls back to enabling all interfaces unless a *management-capable* one
  (CCID or HID) survives — a keyboard-only mask previously slipped past it and
  stranded the device with no software path to rewrite the record.
- **The boot path no longer panics on a host-written LED pin.** A `led_gpio` from
  the phy record that collides with a GPIO presence pin is now ignored (the build
  default is used) instead of panicking every boot; a build whose own LED/presence
  pins collide is caught at compile time.
- **`rsk` no longer hangs against a hostile device** that announces an inflated
  CTAPHID response length and then withholds the continuation frames.
- **`rsk led --transport fido` no longer crashes** on a device that answers the
  ungated LED `CONFIG_READ` with a non-byte-string CBOR value.

## [0.3.2] — 2026-07-08

### Added

- **Releases now build and publish the trusted-display flavor** as
  `rs-key-<tag>-display.uf2` — reproducibility-gated, signed and attested like the
  other flavors (for the Waveshare RP2350-Touch-LCD-2.8; see
  [docs/guides/display.md](docs/guides/display.md)). CI also packages it as a
  build-smoke `firmware-display.uf2` artifact.

### Fixed

- **The trusted-display power button now sleeps the device from *every* on-device
  screen.** The PIN pad, the hold-to-confirm gestures, the "PIN blocked" notice,
  the success pop, and the host Approve/Deny and "Save passkey?" prompts didn't
  poll the sleep/wake button, so pressing it there did nothing (the reported case:
  the PIN-entry screen). Every blocking on-device loop now honors the button —
  sleeping blanks and, when a device PIN is set, auto-locks; a host ceremony
  interrupted this way is aborted (declined/cancelled), never approved.

- **A management-key mutual auth wrongly cleared the PIN verification, breaking
  `age-plugin-yubikey`'s first-run.** The 9B management key stores pin-policy
  ALWAYS, and a successful GENERAL AUTHENTICATE re-locked the session PIN even for
  the management key — but that re-lock should only follow an actual key-slot sign
  (it already gates the *check* on `is_key`). A client that verifies the PIN,
  mutually authenticates the management key, then signs with a pin-policy=ONCE slot
  key (age-plugin's generate order) hit `6982` on the sign. Now only an `is_key`
  slot sign re-locks the PIN, matching a real YubiKey.

- **PIV certificates over 256 bytes were invisible to `yubikey.rs`-based tools
  (e.g. `age-plugin-yubikey`).** A Case-3 `GET DATA` (command data, no `Le` — how
  `yubikey.rs` reads slot certificates) returned an oversized body whole instead
  of chaining it with `61xx` / `GET RESPONSE`. Clients with a short-APDU receive
  buffer dropped the read, so a retired-slot age identity showed as "(Empty)"
  right after it was generated. The CCID dispatcher now caps a no-`Le` response at
  256 and chains the remainder, matching a real YubiKey (`docs/protocol.md` §1.1).
  `ykman` / OpenSC were unaffected (they read with an extended `Le`).

## [0.3.1] — 2026-07-06

### Added

- **PicoForge hardware config over FIDO.** `authenticatorConfig`'s vendorPrototype
  (`0xFF`) arm now accepts PicoForge's physical-config command IDs (`PhysicalVidPid`,
  `PhysicalLedGpio`, `PhysicalLedBrightness`, `PhysicalOptions`), writing the phy
  record — so PicoForge can set VID/PID, LED and options over FIDO with no PC/SC.
  Gated by an `acfg` pinUvAuthToken. Details in `docs/protocol.md` §11.
- **Device configuration over FIDO (CTAPHID), PIN + touch gated.** A new
  `authenticatorVendor 0x41` subcommand `CONFIG_WRITE (0x0C)` writes device config
  over the FIDO HID transport — for hosts where PC/SC / pcscd can't read or write
  the CCID interface. Targets: the management enabled-apps TLV (`EF_DEV_CONF`) and
  the phy record (`EF_PHY` — VID/PID, USB interfaces, LED wiring, presence-timeout)
  and the LED config block (`EF_LED_CONF`, applied **live**); each lands in the same
  record the CCID read path echoes. Gated by a physical touch and, when a PIN is
  set, a `pinUvAuthToken` (`acfg` permission) — stronger than the CCID path's
  presence-only, since CTAPHID is reachable by any unprivileged host process.
  `CONFIG_READ (0x0D)` returns the phy / LED record (ungated) so a host can
  read-modify-write it over FIDO with no PC/SC at all; `rsk hw --transport fido`
  and `rsk led --transport fido` use this. Wire format in `docs/protocol.md` §9.
- **Firmware flash-size ratchet in the gate.** `check.sh` fails if the shipping
  image grows past a ceiling that hugs the current size (well under the 2560K
  code region) — a runaway dependency or surprise growth trips it early. Ratchet
  it down when the image shrinks; bump `FIRMWARE_FLASH_BUDGET_KIB` for a
  legitimate feature.
- **Host-crate coverage floor.** `deep-checks` gained an `llvm-cov` job that
  floors host-crate line coverage (a regression alarm; the embedded image is
  not host-measurable).
- **Cognitive-complexity ratchet in `deep-checks`.** `scripts/complexity_gate.sh`
  fails if any crate-library function crosses a cognitive-complexity ceiling — a
  daily regression alarm for new hotspots, the coverage floor's sibling. Lower
  the ceiling as the peak falls. rust-code-analysis is pulled ad-hoc, so it
  never joins the pinned dev shell.
- **`scripts/metrics.sh`** — advisory refactor reconnaissance (function
  complexity, firmware size, generic monomorphization). Not a gate; the tools
  are pulled ad-hoc so they never join the pinned dev shell.

### Changed

- **`deep-checks` runs daily** rather than weekly (Miri, fuzz, Kani, repro,
  coverage, complexity).

## [0.3.0] — 2026-07-03

### Added

- **Trusted-display build (experimental, opt-in).** A screen-and-touch RS-Key
  variant for the Waveshare RP2350-Touch-LCD-2.8, behind the `display` cargo
  feature (`firmware-display` nix flavor). The screen turns the key into a
  *trusted display* — the operations that matter happen on the device's own glass,
  not on the host:
  - **Approve / Deny** paints the *real* relying party for every touch-gated
    operation, so a signature can't be produced without a physical tap on a screen
    showing the true `rpId` (refuse → `OPERATION_DENIED`); a registration shows a
    *Save new passkey?* card. A look-alike id too long for the box is clipped with
    a truncation marker so its prefix can't masquerade.
  - **On-screen PIN entry** — built-in user verification (getInfo `options.uv`; a
    `pinUvAuthToken` minted from the on-screen pad against the same `EF_PIN`), and
    a CCID **pinpad** (`bPINSupport` / `PC_to_RDR_Secure`) so GnuPG and OpenSC
    collect the OpenPGP / PIV PIN on the panel — the PIN never crosses USB. Every
    PIN screen names which credential it collects, an eye toggle reveals the
    digits, and "N tries remaining" is shown up front.
  - A dedicated **device PIN** (separate from the FIDO clientPIN) gating the
    on-device UI, with **lock / unlock**, display **sleep** (image-retention
    guard + wake button), and set / change PIN on the panel.
  - **Passkeys** — browse resident credentials, **rename** (a device-local
    nickname that never re-seals the box) and **delete** on-device.
  - **Apps** — a read-only browser of OpenPGP / PIV / OATH state (no PIN, no
    secret, no OATH code — the device has no clock), plus on-device **PIV key
    generation** (EC P-256/P-384, Ed25519, X25519, RSA 2048/3072/4096) into empty
    retired slots.
  - **Settings** — device & FIDO PINs; a PIV PIN / PUK / unblock / **protect
    management key** (ykman `--protect`) sub-menu; on-screen **BIP-39 / SLIP-39
    recovery** export (derived on-device, never over USB) and backup-window status;
    an **audit log**; **factory reset**; a **Firmware** screen that reboots to
    BOOTSEL for an over-USB update; and live brightness / display-sleep /
    touch-timeout that persist across reboots.
  - A standard **screenless key compiles none of it** — the whole UI stack
    (`rsk-ui`, `embedded-graphics`, `u8g2-fonts`) is `dep:`-gated and the build
    asserts it absent from the default image, so an ordinary build is
    byte-for-byte unaffected. The UI model, geometry and glyphs live in the
    host-tested + Kani-proved `rsk-ui` crate. See
    [`docs/guides/display.md`](docs/guides/display.md). Built up across bcdDevice
    `0x0784`–`0x07D5`.

- **PIV: RSA-3072 and RSA-4096 keys.** Generate, import, sign / decrypt,
  attestation and metadata gained RSA-3072/4096 (the applet buffers were lifted
  off their RSA-2048 ceiling); on a display build the on-device **Generate key**
  chooser offers RSA via a 2048 / 3072 / 4096 sub-picker. RSA-1024 stays disabled.
  bcdDevice `0x07C4` → `0x07C6`.

- **PIV: Ed25519 and X25519 keys** (algorithm ids `0xE0` / `0xE1`, Yubico 5.7
  PIV). Generate (Ed25519 with an RFC 8410 self-signed cert; X25519 is
  key-agreement-only), import (raw seed / scalar, yubikit tags `0x07` / `0x08`),
  sign / key-agree, metadata and attestation — interoperating with `ykman` /
  `yubico-piv-tool` (an imported X25519 scalar is byte-flipped to the little-endian
  form standard tooling sends, so the slot's public key matches). bcdDevice
  `0x07C3` → `0x07C4`.

- **Configurable multi-LED effects engine.** Boards with a chain of addressable
  WS2812 LEDs light the whole strip with per-status animated effects (`vapor`,
  `bounce`, `flow`, `sparkle`, `legacy`) via `rsk led --effect/--speed`; the
  connected count is a runtime phy setting (`rsk hw --led-num`, TLV tag `0x0E`)
  bounded by the `MAX_LEDS` build ceiling (a value over it saturates, never
  panics). `EF_LED_CONF` grows to 17 bytes; older blocks still load. Thanks to
  @Curious-r. bcdDevice `0x0780` → `0x0783`.

- **Configurable GPIO presence button (`PRESENCE_PIN`).** The user-presence input
  can move from BOOTSEL to a dedicated GPIO at compile time (`PRESENCE_PIN=<0..=29>`,
  active-low with a pull-up by default, or `PRESENCE_ACTIVE_HIGH=1` for a touch
  sensor / button-to-VCC); the pin is guarded against colliding with the LED and is
  rejected on a `display` build. One new documented `unsafe`. Thanks to @lpiob
  ([#17](https://github.com/TheMaxMur/RS-Key/pull/17)). bcdDevice `0x0791` → `0x0793`.

- **`rsk-tui` can export the seed as SLIP-39 shares** (tools/tui 0.2.4). The Backup
  section gains "Export seed (SLIP-39)" beside the BIP-39 export, revealing the seed
  as a 2-of-3 Shamir share set (via the in-tree `rsk-slip39` crate) that recombines
  with `rsk backup restore --scheme slip39`.

### Changed

- **Touch timeout is configurable; phy tag `0x08` now follows pico-fido.** Tag
  `0x08` (previously an unused presence-button GPIO) now means `PresenceTimeout` —
  the touch-wait in seconds — matching pico-fido / PicoForge, so a PicoForge config
  or `rsk hw --touch-timeout <secs>` sets it (absent / `0` keeps the 30 s default).
  bcdDevice `0x0783` → `0x0784`.

- **`rsk-tui` gets a curated colour theme** (tools/tui 0.2.3). On truecolor / 256-
  colour terminals the cockpit uses a fixed brand palette with rounded borders and
  an explicit selection bar; a 16-colour terminal keeps the adaptive named-ANSI
  colours. Override with `RSK_TUI_TRUECOLOR=1|0`. No `--once` / `--json` change.

- **`rsk-tui` status labels are single-sourced** (tools/tui 0.2.2). The `--once`
  printer and the cockpit now share the model's label mappings, which changes three
  `--once` labels (seed lock "… disabled until unlock", secure boot "ENABLED (not
  locked)", un-probed applets "not probed").

### Fixed

- **Maximal credential requests now fit the credential box.** A registration
  within every advertised limit (a 253-byte `rpId`, a 64-byte user.id, 64-byte
  name / displayName and a 127-byte credBlob) could overflow the sealed credential
  box or its resident bookkeeping and be rejected (`CTAP2_ERR_OTHER` /
  `KEY_STORE_FULL` / `REQUEST_TOO_LARGE`), and a large credential that did register
  could then never assert. The three ceilings are now **derived** from the field
  maxima so they can't drift below what the device advertises: `CRED_BOX_MAX` (748)
  sizes create / assert / reseal, `RP_REC_MAX` (314) the resident `EF_RP` record,
  and `MAX_RAW_SUBPARA` (384) a maximal `updateUserInformation`; getInfo's
  `maxCredentialIdLength` and the published metadata report the real 748, and
  over-maximum inputs are rejected explicitly with `INVALID_LENGTH`. Older records
  load unchanged. bcdDevice `0x07E7` → `0x07EC`.

### Security

- **Additional defense-in-depth hardening** (four items, none independently
  exploitable; bcdDevice `0x07DD` → `0x07DE`):
  - **credProtect is now range-checked.** makeCredential rejected nothing for a
    credProtect value outside `{1,2,3}` and stored it verbatim; `getAssertion`
    enforces protection by exact match, so an out-of-range value silently meant
    *no* protection. It now returns `CTAP2_ERR_INVALID_OPTION` (§12.1).
  - **hmac-secret-mc empty-salt parity.** makeCredential now rejects an
    hmac-secret-mc request with an empty salt up front (`MissingParameter`),
    matching the existing `getAssertion` hmac-secret guard (previously this was
    only caught later by the length check in `hmacsecret::eval`).
  - **credentialManagement enumeration counters widened to `u16`.** The `skip` /
    `total` / begin-next counters were `u8` and saturated at 255, so on a fully
    provisioned store (`MAX_RESIDENT_CREDENTIALS = 256`) the 256th RP/credential
    was invisible to (and undeletable via) enumeration. The wire encoding is
    unchanged for ≤255 (canonical CBOR).
  - **RSA-keygen fast path resets the incoming command chain.** The CCID keygen
    fast path already dropped a stale GET RESPONSE tail (`clear_pending`); it now
    also resets a half-accumulated CLA-`0x10` command chain (`clear_chaining`,
    scrubbing it) so an interrupted chain cannot prepend onto a later command.
- **Missing-authorization fixes in the Yubico-management and rescue applets**
  (two defects in never-before-audited utility applets; bcdDevice `0x07DC` →
  `0x07DD`):
  - **Rescue OTP-fuse writes now require an on-device user-presence confirmation.**
    The two irreversible fuse burns — page-58 access lock (`INS 0x1B` `P1=0x58`,
    `"LOCK58"`) and `ROLLBACK_REQUIRED` (`P1=0x48`, `"ROLLBK"`) — were the only
    privileged rescue commands without the `require_presence` gate every sibling
    op (attestation sign, cert/phy write, reboot-to-BOOTSEL) enforces. Their magic
    payload is a source-visible constant, not authentication, so an unauthenticated
    USB host could permanently burn a fuse with no operator consent. Both now
    prompt (`6985` if declined); idempotent no-ops still return `OK` without a
    prompt. (`crates/rsk-rescue/src/lib.rs`.)
  - **Management WRITE CONFIG (`INS 0x1C`) now requires user presence.** It was
    entirely unauthenticated and the `CONFIG_LOCK` byte it stores was never
    enforced, so a USB host could persistently spoof the reported DeviceInfo. The
    write now prompts for on-device confirmation (`6985` if declined), matching
    every sibling applet's write path. (`crates/rsk-mgmt/src/lib.rs`.)
- **PIV and CCID defense-in-depth hardening** (no exploitable vulnerability
  found; three items; bcdDevice `0x07DB` → `0x07DC`):
  - **PIV `GENERAL AUTHENTICATE` challenge is now bound to its issuing
    algorithm.** A 9B mutual/single-auth challenge issued under one algorithm
    (3DES `chal_len` 8 vs AES `chal_len` 16) could structurally be answered under
    the other; AES-192 and 3DES share a 24-byte key, so the key-length gate alone
    did not separate them. This was **not** exploitable (the witness always
    requires knowledge of the management key, and every replay failed closed with
    `has_mgm` staying false), but the `Session` now records `chal_algo` at issue
    and refuses a step-2 whose algorithm differs.
  - **PIV GET DATA / MOVE KEY clamp the stored object length.** `get_data` and
    `move_key` sliced a `MAX_OBJECT` (1900-byte) buffer by the full length
    `Storage::read` returns, which would panic on a stored value longer than the
    buffer. Every host writer already caps at `MAX_OBJECT` (so this was reachable
    only by a raw flash write — a stronger attacker than the USB host), but the
    readers now clamp with `n.min(MAX_OBJECT)`, returning the prefix instead of
    panicking. Matches the existing `EF_PIVMAN_DATA` clamp pattern.
  - **CCID RSA-keygen fast path clears the GET RESPONSE remainder.** The dual-core
    `try_rsa_keygen` / `try_piv_rsa_keygen` fast paths bypass
    `Dispatcher::process`, which is what normally drops a stale chained-response
    tail, so a host interleaving `chained-response → GENERATE → GET RESPONSE` was
    re-served its own prior tail. This crossed no trust boundary (same principal;
    a SELECT to another applet clears the buffer first), but the fast paths now
    call `Dispatcher::clear_pending()` to match ordinary dispatch.

- **PIV and OATH authentication fixes** (bcdDevice `0x07DA` → `0x07DB`):
  - **PIV management-key authentication bypass via an encryption oracle
    (critical).** `GENERAL AUTHENTICATE` had a symmetric-algorithm tag-`0x81`
    ("internal authenticate") branch for slot `9B` that returned
    `E(mgm_key, caller_bytes)` with no `has_mgm`, no PIN (`9B` is not a key slot,
    so the PIN gate was skipped) and no touch (default `9B` policy is
    `TOUCHPOLICY_NEVER`). Because the management-key cipher is deterministic ECB,
    an unauthenticated USB host could chain it with the applet's own single-auth
    challenge — request a plaintext challenge `R`, ask the oracle for `E(mgm,R)`,
    submit that as the response — and the card's `D(mgm,·)==R` check would pass,
    setting `has_mgm` with **zero knowledge of the management key**. That grants
    full, persistent PIV takeover (generate/import/overwrite slot keys, `PUT DATA`,
    rotate the management key, reset PIN/PUK counters). It is a distinct-mechanism
    sibling of the earlier mgmt-key bypass, whose `ChallengeKind` binding did not
    cover it. **Fix:** the symmetric tag-`0x81` branch (which has no legitimate PIV
    client) is removed, so the only sanctioned `9B` flows are mutual-witness
    (tag `0x80`) and single-auth (tag `0x81`-empty challenge → tag `0x82` verify).
    A class-invariant test asserts no `GENERAL AUTHENTICATE` path reachable without
    prior auth can set `has_mgm`.
  - **OATH `CHANGE PIN` unlimited OTP-PIN guessing at the retry floor (medium).**
    `cmd_change_otp_pin` decremented the OTP-PIN retry counter with a saturating
    subtraction but, unlike `cmd_verify_otp_pin`, did not refuse at the floor —
    once the counter reached 0 it stayed 0 and the PIN comparison kept running on
    every request, an unlimited online brute-force of the store-unlocking OTP-PIN
    (a residual sibling of the earlier `CHANGE PIN` finding). **Fix:** both `VERIFY`
    and `CHANGE` now go through a single `spend_and_match_otp_pin` chokepoint that
    refuses at `rec[0]==0`; legitimate recovery after lock-out is `RESET` (which
    wipes the store), not more guesses. **Behavior change:** a correct old-PIN no
    longer recovers a locked-out OTP-PIN via `CHANGE`; use `RESET`.
- **OTP, OpenPGP, U2F and audit-journal hardening** (bcdDevice `0x07D9` →
  `0x07DA`):
  - **OTP `SLOT_SWAP` access-code bypass (high).** `cmd_swap` was the only
    slot-mutating OTP command that did not check the per-slot access code that
    `cmd_configure`/`cmd_update` enforce: it unsealed both target slots (the seal
    read never compares the access code) and relocated/deleted them unconditionally.
    An unauthenticated USB host (CCID or the HID keyboard frame, no PIN/code/touch)
    could `SLOT_SWAP` a programmed, access-code-protected slot to **silently delete
    or relocate** it — persistently breaking a challenge-response credential used
    for LUKS / KeePassXC / pam_yubico. An unbounded swap offset could also orphan
    the slot at an FID outside the addressable 1..=4 range. `cmd_swap` now requires
    the access code of every non-empty slot it touches (an unprotected slot's code
    is all-zero, so a plain `ykman otp swap` of unprotected slots is unchanged) and
    rejects out-of-range offsets; the same offset bound is applied to
    `cmd_configure`/`cmd_update`/`cmd_calculate`. Integrity/availability only — the
    config stays GCM-sealed (no secret exfiltration).
  - **OpenPGP `read_public` unclamped stored length (hardening).** `read_public`
    returned the value's full `Fs::read` length without `n.min(out.len())` — the
    6th member of the OpenPGP stored-length family. Latent only (`EF_PB_*` is not
    host-writable beyond its bound), now clamped like every other reader.
  - **U2F attestation-chain read (hardening).** The org-attestation branch sliced
    `cert[..n]` on the full stored length with only a size margin; now clamps
    `n.min(cert.len())`, matching the sibling `EF_EE_DEV` branch.
  - **Audit-journal meta window (hardening).** `load_meta` now fails closed to
    genesis when a persisted `EF_AUDIT_META` claims a window wider than
    `AUDIT_RING_SLOTS`, so a flash-corrupted meta can't overrun the export buffer.
  - **`BACKUP_EXPORT` docstring corrected** to match behavior (only
    `BACKUP_FINALIZE` seals the window; repeat export before finalize is safe).
- **FIDO, OpenPGP and OATH fixes** (bcdDevice `0x07D8` → `0x07D9`):
  - **FIDO `getNextAssertion` user-presence bypass (high).** `getAssertion` armed
    the multi-credential `getNextAssertion` queue during resident discovery
    *before* its user-presence gate, and no path tore the queue down when that gate
    failed; `getNextAssertion` performs no presence check of its own. So on a
    device holding ≥2 discoverable credentials for one RP, after the user
    **declined or ignored** the touch, a host could still pull valid `UP=1`
    assertions for credentials #2..N with no touch — defeating the test of user
    presence. `get_assertion` now calls `gna.reset()` on any error return (CTAP 2.1
    §6.3: getNextAssertion only continues a *successful* getAssertion).
  - **OpenPGP `GENERATE` OOB panic on a short algorithm attribute (medium).** A
    PW3-written 1–2 byte `C1/C2/C3` DO (`PUT DATA` caps no minimum length) made
    `GENERATE ASYMMETRIC KEY PAIR` index the RSA modulus-size bytes past the slice
    → panic/reset on every `GENERATE` for that slot. The earlier clamp only bounded
    the *over*-long case; both `generate` and `rsa_generate_params` now reject an
    attribute shorter than 3 bytes, matching the guarded sibling `info::slot_algo`.
  - **OATH OTP-PIN counter glitch-hardening (defense-in-depth).** `VERIFY PIN` /
    `CHANGE PIN` now persist and read back the retry-counter decrement *before* the
    PIN compare (mirroring the FIDO clientPIN gate), so a fault-injected or failed
    flash program can't widen the 3-try OTP-PIN limiter.
  - **FIDO `verify_pin_hash` self-guards the retry decrement (defense-in-depth).**
    Added an in-function `retry == 0` check before `pin_data[0] -= 1` (matching
    `verify_pin_at`), so no future caller can underflow the PIN retry budget in a
    release build without overflow-checks.
- **OpenPGP, OATH and FIDO fixes; `rsk` receipt binding** (bcdDevice `0x07D8`;
  `rsk` 0.3.1; `rsk-tui` 0.2.1):
  - **OpenPGP `GET DATA` unclamped length → OOB brick (high, ×2 sites).** Both the
    generic top-level Flash DO (`login`/`url`/private DOs) and the `C1/C2/C3`
    algorithm-attribute path returned the value's full stored length, so an
    over-long PW3-written object panicked the device on every read (persistent
    DoS reached by `gpg --card-status`). `get_data` now clamps `data_len` to the
    scratch buffer at the single chokepoint, plus a defensive clamp at the extend.
  - **OATH access-code / OTP-PIN bypasses (high, ×2).** `SET PIN` now requires a
    validated session (an unauthenticated host could mint the unlock secret on a
    locked applet); `CHANGE PIN` now spends a retry on a wrong old-PIN (it was an
    unlimited brute-force oracle that recovered the OTP-PIN and unlocked the store).
  - **FIDO `setMinPINLength` truncation (medium).** A `newMinPINLength` above the
    max PIN length is now rejected before the `as u8` store, which otherwise
    truncated (e.g. 256 → 0) and silently defeated the monotonic enterprise floor.
  - **`rsk offboard` receipt binding (medium).** The signed wipe receipt is now
    bound to the journal window it presents (recompute + compare the head, hard-fail
    a missing RESET), matching `rsk audit`; the verify ceremonies also validate
    device-supplied checkpoint fields instead of raising a traceback.
  - **Defense-in-depth (low).** Clamped five remaining `Fs::read` readers
    (`phy`/`largeblobs`/vendor `unlock`/`makeCredential` att-chain/OpenPGP DEK) to
    their buffers; fixed the OpenPGP `GET DATA 0x7A` stale-scratch over-read;
    rejected the 2-byte TLV tag form in OATH `PUT`; hardened the `rsk-tui` audit
    view and `rsk led` against malformed device responses.

- **Full-tree audit fixes.** Found and fixed:
  - **PIV management-key authentication bypass (critical).** `GENERAL
    AUTHENTICATE` shared one session challenge field between the single-auth
    (plaintext challenge) and mutual-auth (encrypted witness) handshakes, so a
    host could read the plaintext single-auth challenge and replay it as the
    mutual-auth witness to authenticate as the card administrator with no
    knowledge of the management key — no PIN, no touch. The challenge is now
    tagged with the flow that issued it and can only be consumed by that same
    flow.
  - **OpenPGP `GET DATA` over-long-DO brick (two more sites).** The cardholder
    certificate (`7F21`) read-out and the generic `DoWriter` flash-DO builder
    sliced/advanced a fixed 1024-byte buffer by the value's *full* stored length;
    a PW3 host can `PUT DATA` an over-long cardholder cert/name, so a later `GET
    DATA 65/6E/7F21` (issued by `gpg --card-status`) panicked — a persistent
    brick. Both are now clamped to the buffer, matching the earlier `info.rs` fix.
  - **OATH `VERIFY CODE` (INS `0xB1`) now honours the access code.** It lacked the
    `validated` gate every other stored-data command has, so a locked applet
    answered it — a replayable oracle on the primary credential's current OTP
    across the access-code boundary. Now gated.
  - **Trusted-display delete-confirmation clips the identity.** The
    delete-passkey confirmation drew the untrusted rpId/account unclipped with no
    truncation marker, unlike the approve/add ceremonies; a padded look-alike
    rpId could overflow the card silently. Now ellipsized + marked to the card.
  - **OpenPGP private keys are AES-256-GCM-sealed with a fresh nonce.** The DEK
    seal used one fixed (key, IV) AES-CFB across every key slot, so the block-0
    keystream repeated and a flash-dump attacker could recover the XOR of two
    same-format scalars' first bytes; CFB was also unauthenticated. Sealing now
    uses AES-256-GCM under a synthetic per-record nonce (`HMAC(dek, fid ‖ key)`),
    adding authentication and eliminating the reuse. Keys in the old CFB format
    still load (trial-decrypt fallback) and are re-sealed to the new format the
    first time they are used — no reprovisioning needed.
  - **The release pipeline no longer ships the `no-touch` firmware.** The release
    workflow built and published four `no-touch` flavors (user-presence bypass,
    marked "never ship") as signed, SLSA-provenanced public assets. It now builds
    and publishes only the four touch-required flavors, with a guard that fails
    the release if any `no-touch` asset is present.

- **FIDO master seed sealed with authenticated ChaCha20-Poly1305.** The device
  master seed and the org attestation scalar (`EF_KEY_DEV` / `EF_ATT_KEY`) were
  sealed with AES-256-CBC under one fixed serial-hash IV shared across both
  slots, and carried no MAC — the same fixed-IV / no-authentication class as the
  OpenPGP DEK above, but at the root of the FIDO identity. They are now
  ChaCha20-Poly1305-sealed (new tags `0x02` pre-OTP / `0x12` OTP-arm) under a
  synthetic per-record nonce (`HMAC(HMAC(nonce_key, fid), value)`), so the seed
  and the attestation key never share a nonce and a flash fault or tamper is
  detected rather than silently decrypting to a corrupted seed. Records in the
  legacy CBC (`0x01`/`0x11`) and PIN-wrapped (`0x03`/`0x13`) formats still load
  and are re-sealed forward at boot / the first PIN verify — no reprovisioning,
  and every passkey survives the upgrade.

- **Pre-release cross-review hardening.** An adversarial re-review of the two
  unreleased hardening commits (the trusted-display arc and the pico-keys
  carry-over below) — the ones that had not yet been cross-reviewed before a
  release tag — found and fixed:
  - **OpenPGP over-long-DO brick, two remaining sites.** `GENERATE`,
    `rsa_generate_params` and key `IMPORT` read the algorithm-attribute DO into a
    fixed 16-byte buffer and sliced it by the value's *full* stored length; a
    PW3 host can `PUT DATA` an over-16-byte `C1/C2/C3`, so the slice panicked
    (device brick). Clamped to the buffer, matching the earlier `info.rs` fix.
  - **OTP slots and OATH credentials now survive a later OTP-MKEK burn.** Both
    seal under the device root key, which changes when the fuse MKEK is burned;
    neither had the pre-OTP recovery arm the FIDO seed / PIV / attestation key
    already use, so a secret provisioned *before* a burn became unreadable (OTP)
    or was double-encrypted and destroyed (OATH) on the first post-burn boot. The
    boot migrations now trial-decrypt under the pre-OTP arm and re-seal under the
    OTP arm.
  - **OATH OTP-PIN survives an OTP-MKEK burn.** The new OTP-rooted verifier gained
    the same `without_otp()` match-and-re-store fallback the PIV / OpenPGP / FIDO
    PINs use, so a PIN set before a burn still verifies afterwards — restoring the
    burn-immunity the legacy serial-only hash happened to have.
  - **The reboot-to-BOOTSEL user-presence gate can no longer be bypassed.** The
    vendor applet exposes the same reboot verb as the (gated) rescue applet, over
    both the CCID and CTAPHID transports; its `1F/01` (BOOTSEL) is now gated
    identically. A warm restart (`1F/00`) stays ungated.
  - **Trusted-display: the Add-passkey (enrollment) screen marks a truncated
    relying-party id.** The makeCredential screen dropped the truncation marker
    for a clamped look-alike id whose prefix fit the box — the phishing vector the
    Approve screen already closed. It now forces the marker like the Approve path.
  - **`rsk-wipe` rejects a degenerate `FLASH_SIZE`.** `FLASH_SIZE=0` passed the
    remaining build asserts and made the erase a silent no-op that still signalled
    success; a lower bound now rejects it.

  bcdDevice 0x07D3 → 0x07D4. Host CLI (`tools/rsk`) 0.2.0 → 0.3.0: `rsk hw` and
  `rsk reboot bootsel` now prompt for the on-device approval the firmware requires
  and explain a `6985` decline instead of failing cryptically.

- **Carry-over hardening from a pico-keys upstream audit.** A review of the upstream
  pico-keys C firmware surfaced design flaws; each was re-verified against the RS-Key
  Rust source. The overwhelming majority were already handled by the port (OATH gate,
  PIV key sealing + admin-auth gates, parser totality, HMAC-DRBG, constant-time
  compares), and this wave closes the remaining gaps:
  - **Yubico OTP slot secrets are now sealed at rest.** The 52-byte slot config —
    which carries the AES-128 key, private UID and the HMAC-SHA1 / OATH-HOTP secret —
    was the one applet still written to flash in the clear. It now goes through the same
    `KeyFid` AES-256-GCM chokepoint as FIDO / PIV / OpenPGP / OATH; a boot pass re-seals
    any pre-existing plaintext slot, so a flash-dump thief no longer recovers the token
    secrets.
  - **The OATH OTP-PIN verifier is OTP-rooted, not a fast serial-only hash.** The
    Nitrokey-style OTP PIN now stores `pin_derive_verifier` (rooted in the OTP MKEK,
    exactly like the OpenPGP / PIV PINs) instead of the legacy `double_hash_pin`; a
    legacy record still verifies and is upgraded on the next successful use.
  - **The device attestation key is AEAD-sealed.** `EF_DEVCERT_KEY` moved from raw
    AES-256-CBC under a public fixed IV with no MAC to AES-256-GCM (random nonce, auth
    tag); a bit-flip in the sealed scalar is now detected rather than silently accepted,
    and legacy CBC records are re-sealed at boot.
  - **Privileged rescue commands require user presence.** Attestation signing over a
    host-chosen digest, attestation-cert overwrite, phy/identity write and
    reboot-to-BOOTSEL now need an on-device confirmation (a touch, or an on-screen
    Approve on the trusted-display build), so a hostile USB host can no longer drive
    them silently. Read-only status and a plain restart stay ungated.
  - **OpenPGP MSE touch policy follows the repointed slot.** The UIF (touch) check for
    PSO:DECIPHER / INTERNAL AUTHENTICATE now follows an MSE key-reference repoint, so a
    cross-wired DEC↔AUT key can no longer be used under the wrong slot's touch policy.
  - **FIDO credMgmt `updateUserInformation` requires an exact userId match** (CTAP 2.1
    §6.8.3), closing a min-length-prefix compare where a prefix (or empty id) matched.
  - **`rsk-wipe` erases the whole target flash.** It reads the same `FLASH_SIZE` build
    knob as the firmware instead of assuming 4 MB, so a 16 MiB board is fully wiped.

  bcdDevice 0x07D2 → 0x07D3. (`rsk-wipe` is a separate binary and carries no bcdDevice.)

## [0.2.8] — 2026-06-21

### Changed

- **A WebAuthn login is a single touch by default.** RS-Key now honors the
  platform's silent pre-flight probe — a `getAssertion` with the `up` option set
  to `false` — by returning the credential-discovery assertion **without**
  polling the button and with the UP flag clear, as the CTAP2 spec and YubiKey
  do. Previously the `up` option was ignored and every assertion polled the
  button, so an `allowCredentials` (non-resident) login — the common security-key
  second-factor flow — cost **two** touches: one for the browser's silent
  pre-flight, one for the real assertion. Resident-credential / passkey logins
  were, and remain, a single touch. A new `strict-up` cargo feature (off by
  default) restores the touch-on-every-assertion behavior for anyone who wants an
  explicit gesture per assertion; `fido-conformance` enables it implicitly so the
  conformance image keeps its validated behavior. See
  [build.md](https://github.com/TheMaxMur/RS-Key/blob/main/docs/build.md).
  bcdDevice 0x077F → 0x0780.
- **Requiring a touch is the unconditional default, not a cargo feature.** The
  `up-button` feature (which was on by default) is gone — the shipped image
  demands a BOOTSEL touch for FIDO / OpenPGP-UIF operations with no flag. The
  no-touch test image, for the automated suites that cannot press a button, is
  now the explicit opt-in **`--features no-touch`** (previously
  `--no-default-features`). The secure default no longer depends on a feature
  being left enabled; the default firmware binary is unchanged.

## [0.2.7] — 2026-06-21

### Security

- **A pre-OTP seed remnant survived OTP provisioning, readable from a flash
  dump without the fused key — now physically scrubbed at the first OTP boot.**
  RS-Key seals the FIDO seed under the device root (`kbase`): chip-serial-only
  before OTP provisioning, the fused MKEK after. Burning OTP re-seals the seed
  from the weaker root to the fused one (`migrate_keydev_boot`), but the
  `sequential-storage` flash log is append-only — an overwrite leaves the prior
  value in place and `remove_item` only flips a header CRC, so the superseded
  *chip-serial-sealed* copy lingered in flash until natural compaction (rare on
  the cold credential partition). Because that root derives from the chip id
  alone — no fuse secret — an attacker with a flash dump plus the chip id could
  recover the seed, and with it every derived FIDO credential, **bypassing the
  OTP hardening entirely.** This is the same class of issue as the upstream
  pico-fido/pico-keys-sdk `flash_clear_file` finding (their "clear" zeroes only
  the length field, leaving the payload); here `sequential-storage`'s logical
  delete is the equivalent, and the device-root seal is the only thing that made
  the steady state safe. Fix: the first boot with the OTP key present now runs a
  one-shot `Fs::compact` — a full garbage-collection lap over the credential
  partition that migrates live records forward and sector-erases every page,
  physically destroying the superseded pre-OTP copies. It is gated by a new
  `EF_HARDENED` flash marker (runs once, before USB attach) and is crash-safe
  (an interrupted lap leaves the marker unset and re-runs next boot). A device
  provisioned OTP-first never creates the remnant and the pass finds nothing to
  scrub. A host-side proof on the real `sequential-storage` + mock-flash stack
  scans raw flash to confirm the remnant is present before the lap and gone
  after (`fuzz/tests/churn_compaction.rs`, mutation-checked). `production.md`
  now documents the pass and recommends burning OTP before enrolling; the
  threat-model/limitations caveats are corrected (the lingering record was
  described as "moot against anything but a fused-key compromise", true only for
  the already-fused soft-lock case, not this one). bcdDevice 0x077E → 0x077F.

## [0.2.6] — 2026-06-21

### Fixed

- **ML-DSA-44 (COSE `-48`) FIDO `getAssertion` hard-wedged the device — the
  post-quantum credential key is now heap-boxed off the worker stack.** The
  optional ML-DSA-44 signature scheme (negotiable from a request's
  `pubKeyCredParams`, unadvertised by default) held fips204's ~16.6 KiB of
  NTT-form keys *inline* on the worker stack, directly below the stack-heavy
  rejection-sampling `sign`. A `.bss` growth since v0.2.5 (the power-cut
  tri-state present-cache + the hybrid ML-KEM-768 seed-backup) had lowered the
  RP2350 worker-stack ceiling from ~238 KiB to ~222 KiB, so an ML-DSA-44
  `getAssertion` overflowed it → memory corruption → `panic-halt`, leaving FIDO
  dark until a USB replug. Reachable as a denial of service: an explicit `-48`
  `makeCredential` followed by `getAssertion` wedges the authenticator even
  though `-48` is unadvertised. `makeCredential` survived because key generation
  is a shallower frame than signing. The keypair is now `Box`-ed onto the
  firmware heap — idle during a FIDO request, since applet keys are reconstructed
  per-operation — freeing ~16.6 KiB at signing depth and restoring a measured
  32–64 KiB of stack margin (verified on hardware by flashing deliberately
  stack-starved builds: passes at −32 KiB, wedges at −64 KiB). The heap stays
  128 KiB, so there is no RSA impact, and a `size_of::<CredKey>()` guard fails
  the build if the key ever regresses back inline. HW-verified on RP2350
  (`tests/60` raw CTAPHID + `tests/61` python-fido2/OpenSSL, ML-DSA-44
  register+login). `bcdDevice` `0x077D` → `0x077E`.

- **`ssh-keygen -t ed25519-sk` (and any Ed25519 FIDO2 credential) failed on
  Windows — EdDSA is now advertised in `authenticatorGetInfo`.** The device has
  always *supported* EdDSA (COSE `-8`): `makeCredential` negotiates it from a
  request's `pubKeyCredParams` and signs with Ed25519. But `-8` was omitted from
  the advertised `algorithms` (0x0A) list, kept out alongside ES256K (`-47`) so
  the FIDO Conformance tool — whose `verifySignatureCOSE` only maps `-7/-35/-36` —
  wouldn't fail trying to verify an EdDSA self-attestation. The Windows WebAuthn
  API (the path Windows OpenSSH takes) **intersects the requested algorithms with
  the advertised list**, so it silently dropped `-8` and the credential create
  failed; macOS/Linux OpenSSH go through libfido2, which sends `-8` directly, so
  it worked there. The shipping/default build now advertises `-8`. The capability
  is unchanged — only the advertisement was added. ES256K (`-47`) stays
  unadvertised (still negotiable from a request). For the conformance run, the new
  `fido-conformance` build feature suppresses `-8` again and
  `metadata/rs-key.conformance.metadata.json` is the matching EdDSA-free Metadata
  Statement (verified by `tests/62` to be the shipping statement minus EdDSA).
  `bcdDevice` `0x077C` → `0x077D`.

- **Two power-cut data-durability bugs in the flash file system, both surfaced by
  the `power_cut` / `fs_ops` fuzz targets (deep-checks) and latent since the
  present-cache landed in v0.2.3.** Neither affects the shipped, verified v0.2.5
  artifacts — both are power-cut-edge, not artifact-integrity.
  - **`delete` orphaned metadata.** `Fs::delete` dropped a file's `EF_META`
    record only when the file's *own* data was present, so a file given metadata
    (`meta_add`) but never written (`put`) kept its metadata after deletion — the
    record read back alive across a reboot, diverging the live key set from the
    model. `delete` now drops metadata unconditionally (O(1) when there is none),
    and `meta_delete` skips the `EF_META` rewrite when the FID had no record, so
    the absent-slot reset sweep stays write-free.
  - **The present-cache could go false-absent after a torn migration.** The boot
    `scan` seeds its negative cache from a bulk `for_each_key`, which can silently
    under-count a key when a power-cut interrupts a `sequential-storage` page
    migration — while the per-key `fetch_item` still recovers it. A clear cache
    bit was trusted as "absent", so committed data/metadata read back lost, and a
    `meta_add` over a false-absent `EF_META` wiped every existing record. The
    cache is now tri-state (`present` + a `decided` authority bit): a clear bit is
    trusted only once a backend probe confirms it, otherwise the reliable
    `fetch_item` decides and the answer is memoised — a false-absent is now
    impossible. Cost: a one-time-per-boot first probe per absent FID (the PIV-tab
    lag returns once after a plug-in, then stays O(1)). `fetch_item` durability is
    pinned by a new `kv_durability` fuzz target (the storage layer in isolation);
    `power_cut` and `fs_ops` now run clean. `bcdDevice` `0x077B` → `0x077C`.

## [0.2.5] — 2026-06-20

### Added

- **Runtime LED hardware config — pin, driver, and wire order are now set at
  runtime via the `phy` record (`rsk hw` / PicoForge), no reflash.** The
  `LED_KIND` / `LED_PIN` / `LED_ORDER` build knobs (below) become *boot
  defaults*: a non-`none` build now compiles all three backends and, at boot,
  applies the data pin (`led_gpio`), driver (`led_driver` — 1=gpio / 2=pimoroni /
  3=ws2812, matching pico-fido / PicoForge), and an RS-Key vendor wire-order tag
  (`led_order`, `0x0D`) from `EF_PHY` — the same record that already drives the
  USB identity. The pin reaches the PIO state machine through a `match` over GPIO
  `0..=29` (embassy has no `PioPin for AnyPin`, but doesn't need one); the wire
  order is a runtime red/green swap, so one binary serves both RGB- and GRB-wired
  parts. New **`rsk hw`** command (`--led-pin` / `--led-driver` / `--led-order` /
  `--get`) does a read-modify-write of only the LED fields (any USB identity is
  preserved) and warm-reboots to apply. A `none` build stays headless and ignores
  the phy LED fields. `bcdDevice` `0x077A` → `0x077B`.

- **Selectable LED backend (`LED_KIND` build knob) — the indicator is no longer
  WS2812-only.** The status engine (boot/processing/touch/idle blink + the
  runtime-configurable colour/brightness in `EF_LED_CONF`) was already
  backend-agnostic; only the render half was hard-wired to the Waveshare's
  addressable WS2812. The render is now chosen at build time: `ws2812` (default —
  the addressable RGB on `LED_PIN`), `gpio` (a plain on/off LED on `LED_PIN`;
  hue/brightness collapse to lit/unlit, but the blink *pattern* still tells the
  statuses apart — so RS-Key now runs on boards with a simple LED, e.g. a bare
  RP2350 or Pico 2), `pimoroni` (a 3-pin PWM common-anode RGB, Pimoroni Tiny 2350)
  or `none` (headless). Only the selected driver and its PIO/PWM dependencies are
  compiled. `bcdDevice` `0x0778` → `0x0779`.

- **`LED_ORDER` build knob — the WS2812 wire byte order is now selectable.** The
  reference Waveshare RP2350-One is unusually **RGB**, the project default; but
  standard WS2812B parts (e.g. the TenStar RP2350-USB) are **GRB**, and driving
  one with the wrong order swaps red↔green (blue is unaffected). `LED_ORDER=grb`
  picks the standard order for such boards; `rgb` (default) keeps the Waveshare
  behaviour. Verified on a TenStar RP2350-USB (16 MB, WS2812 on GP22):
  `LED_KIND=ws2812 LED_ORDER=grb LED_PIN=22 FLASH_SIZE=16M`. `bcdDevice` `0x0779`
  → `0x077A`.

- **Hybrid post-quantum seed-backup channel — the vendor MSE key agreement is now
  P-256 + ML-KEM-768.** The seed-backup channel (`authenticatorVendor` `0x41`,
  `MSE`) is the one place the device hands out a normally non-exportable key — the
  32-byte master seed — so a recorded exchange is the prime harvest-now-decrypt-
  later target: break the ephemeral P-256 ECDH with a future quantum computer and
  the wrapped seed falls out. The handshake now accepts an optional ML-KEM-768
  (FIPS 203) encapsulation key in subCommandParams key 2; when present the device
  encapsulates to it and derives the channel key as
  `HKDF-SHA256("RSK-MSE-PQ-v1", z ‖ ss_mlkem, dev_pub ‖ ct)`, returning the
  ciphertext as response key 2. Both shared secrets feed the KDF, so the channel
  stays confidential unless *both* P-256 and ML-KEM-768 are broken (defense in
  depth — never PQC-only). Only the cheap `encapsulate` direction runs on-device;
  the host keeps the ML-KEM keypair and decapsulates. A host that sends no key 2
  gets the classical channel byte-for-byte, so existing hosts keep working.
  `bcdDevice` `0x0777` → `0x0778`.

- **`alwaysUv` (always require user verification) is supported.** `getInfo`
  advertises the `options.alwaysUv` flag (reflecting its state, `false` at reset)
  and the `toggleAlwaysUv` (`0x02`) `authenticatorConfig` subcommand. While enabled
  (flipped via `authenticatorConfig` toggleAlwaysUv, gated on a pinUvAuthToken with
  the `acfg` permission), every `makeCredential` / `getAssertion` requires a verified
  pinUvAuthToken — an up-only (touch) request is refused with
  `CTAP2_ERR_PUAT_REQUIRED`, even when no PIN is configured. The state persists until
  `authenticatorReset`, which clears it. Completes the FIDO conformance "featureful"
  CTAP2.3 profile's authenticatorConfig requirement. `bcdDevice` `0x0774` → `0x0775`.

- **`getInfo` advertises five optional informational members.** `transports`
  (0x09, `["usb"]`), `maxRPIDsForSetMinPINLength` (0x10, `8`),
  `remainingDiscoverableCredentials` (0x14, the live free resident-key-slot count),
  `attestationFormats` (0x16, `["packed"]`) and `maxPINLength` (0x1D, `63`). Purely
  informational — no behaviour change — and mirrored in the metadata statement (the
  FIDO conformance Authr-Generic test strict-compares each member to it).
  `bcdDevice` `0x0776` → `0x0777`.

### Fixed

- **CTAPHID: an init-type frame received mid-transaction is rejected as
  `ERR_INVALID_SEQ` regardless of its length field.** The `bcnt > maxMsgSize`
  check ran first, so a continuation frame whose sequence byte had the INIT bit
  set — the FIDO Conformance Tools' `HID-1 F-4` corrupts the last frame's seq to
  `CTAPHID_PING + 1` (0x82), leaving random payload bytes as the "bcnt" — usually
  tripped the length guard and returned `ERR_INVALID_LEN` (0x03) instead of the
  required `ERR_INVALID_SEQ` (0x04). The out-of-sequence check now precedes the
  length check. `bcdDevice` `0x0767` → `0x0768`.
- **U2F authenticate resolves the key handle before requesting a touch.** An
  unknown handle (wrong AppID / not minted by us) and a check-only (`P1=0x07`)
  request must be answered immediately — `0x6A80` and `0x6985` respectively —
  without user presence; we prompted for a touch first on `P1=0x03`, so a
  conformance negative test (`U2F-Authenticate F-2`) hung on the button and the
  stream of `UPNEEDED` keepalives desynced the tool's response reader (seen as
  "sequence out of order"). Shares the `0x0768` bump.
- **No `PROCESSING` keepalive before a fast U2F response.** U2F (CTAPHID_MSG) is
  quick apart from the touch wait, but the worker runs on a lower-priority
  executor, so the 100 ms keepalive timer could fire once before a near-instant
  reply (check-only, unknown handle) — and U2FHID hosts, including the FIDO
  Conformance Tool, read that stray `PROCESSING` frame as the response's first
  frame and desync (`U2F-Authenticate P-3`/`F-2`: "sequence out of order"). MSG
  now stays silent unless a touch is pending (`UPNEEDED`); CBOR keeps
  `PROCESSING` for its genuinely slow operations. `bcdDevice` `0x0768` →
  `0x0769`.
- **`CTAPHID_CANCEL` aborts an in-flight request's user-presence wait.** While
  the worker blocked on the touch wait the transport never read further frames,
  so a `CANCEL` sat unread until the (up to 30 s) wait ended — the FIDO
  Conformance Tool's `HID-1 P-10` (cancel during `makeCredential`) and `P-15`
  (cancel during `authenticatorSelection`) timed out. The transport now watches
  for a `CANCEL` on the active channel concurrently with the worker and signals a
  cross-executor abort; the cancelled command returns `CTAP2_ERR_KEEPALIVE_CANCEL`
  (0x2D). A `CANCEL` is also no longer acknowledged with its own frame (per the
  CTAPHID spec).
- **`authenticatorMakeCredential` input validation.** A non-text `rp.name`
  (`Req-2 F-2`) and a `pubKeyCredParams` entry missing its `alg` (`Req-4 F-4`)
  are now rejected instead of accepted.
- **`authenticatorMakeCredential` accepts `options.up=true`.** An explicit
  `up=true` is the default and now succeeds (`Req-6 P-3`); only `up=false`
  remains an `INVALID_OPTION` (`F-1`).
- **getAssertion withholds user name/displayName without user verification.** On
  a multi-credential discovery the response `user` map now carries only `id`
  unless `uv` is set (CTAP §6.2.2 privacy rule, `Discoverable P-2`); the full
  identity is returned once the user is verified. Applies to
  `authenticatorGetNextAssertion` too.
- **credentialManagement enumerateCredentials always reports `credProtect`.** The
  `0x0A` field was emitted only when a non-default level was set; it now always
  appears, defaulting to level 1 (`userVerificationOptional`)
  (`CredMgmt-EnumerateCredentials P-1`).
- **largeBlobs accepts `get=0`.** A read of zero bytes is valid and returns an
  empty fragment instead of `CTAP2_ERR_INVALID_PARAMETER` (`LargeBlobs-1 P-2`).
- **credentialManagement updateUserInformation keeps the credentialId stable.**
  Resealing a credential draws a fresh IV (nonce reuse is forbidden), so the box —
  and the resident id previously re-derived from it — changed, staling the
  platform's stored credentialId; a later `deleteCredential` with that id then
  returned `CTAP2_ERR_NO_CREDENTIALS` (`CredMgmt-UpdateAndDelete P-2`). The update
  now rewrites the credential in place, preserving its stored 42-byte resident id,
  and `getAssertion` returns that stored id instead of re-deriving it (CTAP2.1
  §6.8.5). The signing key / hmac-secret / largeBlobKey are still box-derived, so
  they rotate on an update — full stability needs a per-credential nonce and is
  deferred. `bcdDevice` `0x076F` → `0x0770`.
- **A `pinUvAuthToken` request while a forced PIN change is pending now returns the
  correct per-subcommand error.** With `forcePINChange` set (via `setMinPINLength`
  subcommand param `0x03`), both `getPinToken` (0x05) and
  `getPinUvAuthTokenUsingPinWithPermissions` (0x09) refuse to issue a token until the
  PIN is changed. The FIDO conformance ClientPin forcePINChange tests assert a
  *different* code for each: legacy `getPinToken` (0x05) → `CTAP2_ERR_PIN_INVALID`
  (0x31) (`ClientPin1-NewPin F-1`, `ClientPin2-GetPinToken F-5`); the
  permissions-based `getPinUvAuthTokenUsingPinWithPermissions` (0x09) →
  `CTAP2_ERR_PIN_POLICY_VIOLATION` (0x37)
  (`ClientPin2-GetPinUvAuthTokenUsingPinWithPermissions F-1`). Previously both
  returned `PIN_POLICY_VIOLATION`. The PIN verify itself still succeeds first, so the
  retry counter is untouched. `bcdDevice` `0x0773` → `0x0774` (0x05 fix); the 0x09
  branch followed at `0x0776`.

### Changed

- **Enterprise attestation: `ep` advertised + reflects state, type-1 eligibility
  enforced.** `getInfo` and the metadata statement carry the `ep` option (`false`
  until `authenticatorConfig` enableEnterpriseAttestation flips it `true`), so
  platforms and the conformance tool exercise the enterprise profile. EA is now
  performed only when warranted — platform-managed (type 2) for any RP,
  vendor-facilitated (type 1) only for an RP on a built-in list (empty in shipping
  firmware). Any enterpriseAttestation request now yields a basic_full (x5c)
  attestation: the org/EP cert + `epAtt` when EA is performed, or a non-enterprise
  basic_full with the device's own cert and no `epAtt` for a non-listed type-1 RP
  (CTAP2.1 §6.1.3, conformance Enterprise-Attestation F-6, which requires x5c). A
  request without enterpriseAttestation keeps the default self-attestation. The FIDO
  conformance test RPID is added to the type-1 list **only** under the
  conformance-only `ea-conformance-rpid` build feature, never in a shipped image.
  The metadata `upv` gains `{1,2}` and `{1,3}` and drops the non-MDS3
  `legalHeader`. `bcdDevice` `0x0770` → `0x0772`.
- **EdDSA (-8) and ES256K (-47) are no longer advertised in `getInfo.algorithms`
  or the metadata.** The FIDO conformance tool's shared `verifySignatureCOSE` maps
  only `-7`/`-35`/`-36` for elliptic curves, so it throws "hashFunction missing"
  verifying a packed self-attestation over an EdDSA or secp256k1 credential
  (`MakeCred-Resp P-06`). Both stay fully implemented — makeCredential negotiates
  `-8`/`-47` from a request's `pubKeyCredParams` — only the advertisement is dropped
  (the same approach as ML-DSA-44), leaving the advertised set at the
  tool-verifiable NIST curves ES256/ES384/ES512. getInfo, `authenticationAlgorithms`
  and `authenticatorGetInfo.algorithms` kept in sync (`tests/62`). `bcdDevice`
  `0x0772` → `0x0773`.
- **`getInfo` advertises the `authenticatorConfigCommands` member (`0x1F`).** It
  lists the supported `authenticatorConfig` (0x0D) subcommands —
  `enableEnterpriseAttestation` (0x01), `toggleAlwaysUv` (0x02) and `setMinPINLength`
  (0x03). The FIDO conformance AuthenticatorConfig suite requires it (the
  enable-enterprise-attestation test asserts the array contains `0x01`, the
  "featureful" CTAP2.3 profile requires `0x02`, and the suite's `before` hook reads
  it). Mirrored in the metadata statement. Shares the `0x0774` bump (`0x02` arrived
  with alwaysUv at `0x0775`, below).

## [0.2.4] — 2026-06-19

### Added

- **The `rsk` CLI can run without Nix.** A `tools/pyproject.toml` packages the
  CLI so it installs from any Python ≥ 3.9 toolchain —
  `uvx --from ./tools rsk …`, `uv tool install ./tools`, `pipx install ./tools`,
  or plain `pip`. The Nix dev shell stays the primary, pinned path; this mirrors
  its CLI runtime deps (`hidapi`, `cryptography`, `pyscard`, `fido2`,
  `mnemonic`, `shamir-mnemonic`) for hosts without Nix. See
  [tools/README.md](tools/README.md). Host-tool only; no `bcdDevice` bump.

### Changed

- **FIDO2 PIN entry is now uniform across the CLI.** Commands disagreed on how
  to take a PIN: most accepted only `--pin` (and aborted on a PIN-protected
  device when it was omitted), while `fido list-passkeys` and `fido set-pin`
  prompted interactively with no flag at all. Every PIN-gated command (`backup
  export`/`restore`, `audit log`/`verify`, `lock enable`/`disable`, `inventory
  verify`, `fido list-passkeys`/`set-pin`/`attestation import`/`clear`) now
  accepts the PIN **either** way — `--pin` flag **or** an interactive prompt —
  through one chokepoint (`rsk.common.resolve_pin`) that only prompts when the
  device actually has a PIN, so touch-only devices are never asked. Host-tool
  only; no `bcdDevice` bump.
- **The `rsk-tui` cockpit now routes PIN entry through one chokepoint too.** Its
  four per-action PIN steps collapsed into a single `App::gate_pin` +
  `Step::PinThenRun`, so "prompt for the FIDO2 PIN iff the device has one, else
  run" lives in exactly one place (mirroring the CLI's `resolve_pin`). PIN-vs-
  phrase collection in the modal flow is now explicit instead of a catch-all (a
  stray text input can no longer land in the PIN buffer), and the four
  `device requires a PIN` strings were unified. No behaviour change for users;
  host-tool only, no `bcdDevice` bump.

### Fixed

- **`rsk secure-boot` no longer refuses provisioning on a chip with a benign
  `LOCK_NS`.** `pages_locked()` read the whole OTP lock row, so a pre-set
  non-secure-page lock (`LOCK_NS=1`, `0x040404`) looked like a bootloader lock
  and wrongly blocked `load-key`; it now masks `LOCK_BL` specifically. Host-tool
  only; a mutation-proven regression test was added.

### Security

- **Transparency-log monitoring for our release signing identity.** A scheduled
  GitHub Action (`sigstore/rekor-monitor`) watches the Rekor log for entries
  signed under our release workflow's OIDC identity, so illegitimate use of it —
  a signature we did not produce — becomes detectable, complementing the SLSA
  Build L3 provenance. CI only; see `docs/supply-chain.md`.
- **OATH credential secrets are now sealed at rest.** Every other applet
  (FIDO, PIV, OpenPGP, rescue) AES-encrypts its keys before they reach flash;
  OATH alone stored its TOTP/HOTP shared secrets — and the SET CODE key — as
  plaintext TLV. They are now AES-256-GCM-sealed under the device `kbase`
  (`HKDF(serial_hash, kbase, "OATH/KEYS")`), the same device-seal the PIV slot
  keys use. A one-time boot migration re-seals any credential enrolled before
  this release, so existing accounts keep working. With the OTP MKEK burned, an
  extracted flash image no longer reveals OATH secrets. `bcdDevice` `0x0765` →
  `0x0766`.
- **The at-rest seal path is now enforced by types, not convention.** A slot
  that holds a sealed secret is a `KeyFid`, distinct from a plaintext `u16` file
  id, and the only writer that accepts one is `Fs::put_key(KeyFid, Sealed)` —
  where `Sealed` is produced only by a seal routine. A stray
  `fs.put(key_fid, raw_secret)` no longer compiles (asserted by a `compile_fail`
  doctest). This is the chokepoint whose absence let OATH ship its secrets in
  the clear; every applet's key FIDs were moved onto it.
- **Resident-credential RP domains are now boxed at rest.** A discoverable
  credential's `EF_RP` record stored the relying-party id (the site's domain)
  in cleartext, so a flash dump revealed the *list of sites you hold passkeys
  for* — a privacy leak, even though the keys themselves were sealed. The domain
  is now ChaCha20-Poly1305-boxed under the device seed (the same seal the
  credential body uses), with the rpId **hash** kept in cleartext as the O(1)
  lookup key. A boot migration re-boxes records enrolled before this release.
  Honest residual: the rpId hash remains, so a dump can still *dictionary-attack*
  guessable domains — but the plaintext site list is gone. `bcdDevice` `0x0766`
  → `0x0767`.

## [0.2.3] — 2026-06-18

### Changed

- **LED turns green (idle) as soon as the host configures the device**, instead
  of staying on the red boot status until the first applet command arrives. A
  healthy, enumerated key that nothing is talking to yet — e.g. a Linux host with
  no PC/SC daemon running — used to look dead (red) even though it was ready. A
  device-level USB `Handler::configured` callback now flips the status on
  configuration. `bcdDevice` `0x0764` → `0x0765`.

### Fixed

- **~90 s boot stall (LED stuck on the red BOOT status) on some RP2350 boards.**
  `FidoRng::new` seeds the HMAC-DRBG with 48 bytes from the hardware TRNG, and
  the embassy driver runs an autocorrelation health-check on every generated
  block — on a failed check it soft-resets and re-samples in a loop. At the
  default `sample_count` of 25, consecutive ROSC samples on a marginal unit are
  too correlated, so the check failed almost every time and seeding blocked a
  variable 30–105 s on **every** boot (init runs before the USB pull-up, so the
  device was simply absent from the bus that whole time — looked dead, worst on
  strict hosts). Raising `sample_count` to 1000 decorrelates the samples so the
  check passes first try: **~1.5 s boot, HW-verified** on the affected board.
  Entropy quality is unchanged — the NIST health checks stay enabled and the
  source is the same; the seed is just gathered reliably. `bcdDevice` `0x0763`
  → `0x0764`.

- **PIV tab *still* slow after the present-cache fix below: `GET METADATA` over
  empty key slots.** That bitmap guarded `read` and `size`, but `has_data` — a
  third absent-probe method — still called the backend directly, so a missing
  FID scanned the whole partition. PIV `GET METADATA` checks `has_data(slot)`
  first, and `ykman piv info` / Yubico Authenticator's PIV tab read metadata for
  ~24 mostly-empty slots (`9A/9C/9D/9E` + 20 retired), so each tab switch paid
  ~24 full scans ≈ 4 s of green-blinking even though every individual APDU
  answered in ~30 ms. `has_data` now consults the same bitmap → `O(1)` for an
  absent slot; measured `ykman piv info` **4.16 s → 0.26 s** (~16×) on hardware.
  `bcdDevice` `0x0762` → `0x0763`.

- **Slow applet listing (PIV especially), seen as long green-blinking when
  switching tabs in Yubico Authenticator.** A backend `read`/`size` of an
  *absent* file scanned the entire ~1.4 MB KV partition to confirm absence, so
  enumerating a sparse object range was `O(slots · flash)` — opening the
  Certificates tab probes ~25 mostly-empty PIV certificate slots, each a full
  scan. (OATH had the same class of bug, fixed earlier; PIV/others did not.) The
  filesystem now keeps a fixed present/absent bitmap of all FIDs (rebuilt on
  boot, maintained on every write/remove), so an absent `read`/`size` returns
  without touching the backend — `O(1)` instead of a full scan. `bcdDevice`
  `0x0761` → `0x0762`.

- **USB enumeration race at boot (first field report).** On a Waveshare RP2350
  the device would "blink red and not be recognised," recovering only after
  several replugs. `builder.build()` asserts the bus pull-up, so the host begins
  enumerating the moment the device attaches — but the task that answers control
  transfers (`usb_task`) was spawned only after a block of per-boot init (seed +
  attestation cert + OpenPGP DEK + flash writes, heaviest on a fresh device). The
  host enumerated into an attached-but-mute device and timed out the first
  descriptor request; a lenient host (macOS) usually won, a strict one often did
  not. Boot now completes all that init **before** attaching, and spawns
  `usb_task` immediately after `build()`, so enumeration is serviced with no
  blocking gap. `bcdDevice` `0x0760` → `0x0761`.

## [0.2.2] — 2026-06-15

No firmware change — `bcdDevice` stays `0x0760` and the eight `.uf2` images are
bit-identical to 0.2.0. This release ships the fixed, hardened release pipeline:
0.2.0 published its GitHub Release without provenance, because the SLSA
generator's "append the provenance to the release" model is incompatible with
GitHub's immutable releases (the late asset upload is rejected — even on a draft).

### Changed

- Build provenance now uses GitHub's native `attest-build-provenance`, generated
  from inside a **reusable workflow** (`release-build.yml`). Running the build
  and the attestation in an isolated, identity-bound reusable workflow raises the
  release to **SLSA v1 Build Level 3** (an inline attestation step alone is only
  Build L2). Each `.uf2` is attested keyless (Sigstore/Fulcio + the Rekor log)
  into the **attestation API** instead of being uploaded as a release asset, so
  it stays compatible with immutable releases. Verify with
  `gh attestation verify --signer-workflow …` (`docs/supply-chain.md`).
- All GitHub Actions bumped to their current major versions (off the deprecated
  Node 20 runtime).

## [0.2.0] — 2026-06-15

The cycle since 0.1.0. USB `bcdDevice` is now `0x0760` (incremented once per
firmware change along the way).

### Added

- **Own AAGUID + FIDO Metadata Statement.** The authenticator reports its own
  model identity (`2479c7bf-6b30-5683-9ec8-0e8171a918b7`, a reproducible UUIDv5)
  instead of the inherited pico-fido one, and ships a self-published FIDO
  Metadata Statement (`metadata/rs-key.metadata.json`) with a drift guard.
- **Supply-chain provenance.** Releases now carry SLSA build provenance
  (slsa-github-generator, keyless) and pass a release-time reproducibility gate
  that rebuilds all eight flavors bit-identical before anything is published.
- **Dependency review.** A `cargo-vet` gate (Mozilla / Google / ISRG / Zcash
  audits + recorded exemptions) blocks new unreviewed crates; a new
  `docs/supply-chain.md` documents the whole chain.
- **Versioned documentation site** — `main`, `develop` and tagged versions are
  published side by side with a switcher.
- **Kani proofs** that the OpenPGP import (BER) parser is panic-free and
  terminating, plus a CI guard that `flake.lock` stays in sync with `flake.nix`.

### Changed

- Every GitHub Action is pinned to a commit SHA, kept fresh by Dependabot.
- The physical-attack posture docs are reframed around the published RP2350
  hacking challenges (threat model / OTP fuses / limitations).

### Fixed

- **U2F routing.** A vendor-AID SELECT over CTAPHID_MSG no longer leaves a sticky
  applet selection that routed later U2F REGISTER / AUTHENTICATE / VERSION into
  `0x6D00`; the MSG selection is dropped on every CTAPHID_INIT.
- **OATH performance.** RESET / LIST / CALCULATE-ALL / lookup probed all 255
  credential slots, and each absent slot rescanned flash; they now touch only
  present credentials — OATH RESET dropped from ~39 s to ~0.5 s.
- **USB transport wedge.** Bounding the CTAPHID/CCID IN-endpoint writes stops an
  abandoned transaction from wedging the interface until a replug.
- The OpenPGP card-status self-test now follows GET DATA response chaining.

### Security

- **Constant-time audit fixes** — RSA base blinding on the raw path and
  constant-time OTP access-code comparisons (`docs/ct-audit.md`).
- **Fault-injection fences** on the PIN and secure-boot gates, so a glitched
  single comparison can't skip the check.

## [0.1.0] — 2026-06-13

First public release — an open-source security-key firmware for the Raspberry Pi
RP2350 (Cortex-M33), a behavioral reimplementation of the AGPL-3.0 pico-keys
family that keeps the "enterprise" features in the open tree.

### Security keys / protocols

- **FIDO2 / WebAuthn / U2F** — passkeys (discoverable credentials), second-factor,
  `ssh -t ed25519-sk`, hmac-secret and largeBlobs; user presence gated on the
  BOOTSEL button (the default touch build).
- **OpenPGP card 3.4** — sign / decrypt / authenticate; EC (Ed25519, NIST, brainpool)
  and on-card RSA keygen (2048/3072/4096) accelerated across both cores.
- **PIV** — X.509 slots, attestation, the Yubico management extensions; works
  through PKCS#11 / OpenSC and the OS-native stacks.
- **OATH (YKOATH)** — TOTP / HOTP credential store.
- **Yubico OTP** — slot programming and challenge-response over CCID, plus the
  HID-keyboard typing path.

### Enterprise features, in the open tree

- forceChangePin enforcement, a SHA-256-chained signed audit trail, an opt-in
  `fips-profile`, organizational attestation (import key + chain), and host-side
  fleet inventory / verification / offboarding tooling.

### Hardening

- Secure boot + anti-rollback (RP2350 OTP), keys sealed under an OTP-burned
  device root, and an at-rest soft-lock of the FIDO seed.

### Tooling

- The `rsk` CLI and the `rsk-tui` ratatui dashboard; guided primary + backup
  device pairing; secure-boot key-rotation tooling. Run without the dev shell via
  `nix run .#rsk`, `.#rsk-tui`, and a one-command flasher `.#flash`.

### USB identity

- The default build presents this project's **own** pid.codes identity
  (`0x1209:0x0001`, "RS-Key Security Key") — not a YubiKey masquerade. An opt-in
  `VIDPID=Yubikey5` flavor borrows the YubiKey identity for `ykman` / Yubico
  Authenticator interop.

### Assurance

- 39 fuzz targets, Kani proofs, a Miri pass, power-cut torture, bit-reproducible
  `nix build` images (per platform, per `flake.lock`), and a hardware-verified
  interop matrix ([interop report](assurance/reports/interop.md)).

### Release artifacts

- Eight firmware flavors (`up-button` × `advertise-pqc` × `fips-profile`), each a
  reproducible **unsigned** `.uf2` — on a secure-boot device, seal it with your
  own key before flashing (`nix run .#flash`, or see
  [docs/production.md](docs/production.md)).
- `SHA256SUMS` over every artifact, a keyless [cosign](https://docs.sigstore.dev/)
  signature of it, and a CycloneDX SBOM. See
  [docs/releases.md](docs/releases.md) to verify a download.

[Unreleased]: https://github.com/TheMaxMur/RS-Key/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/TheMaxMur/RS-Key/compare/v0.4.11...v0.5.0
[0.4.11]: https://github.com/TheMaxMur/RS-Key/compare/v0.4.10...v0.4.11
[0.4.10]: https://github.com/TheMaxMur/RS-Key/compare/v0.4.9...v0.4.10
[0.4.9]: https://github.com/TheMaxMur/RS-Key/compare/v0.4.8...v0.4.9
[0.4.8]: https://github.com/TheMaxMur/RS-Key/compare/v0.4.7...v0.4.8
[0.4.7]: https://github.com/TheMaxMur/RS-Key/compare/v0.4.6...v0.4.7
[0.4.6]: https://github.com/TheMaxMur/RS-Key/compare/v0.4.5...v0.4.6
[0.4.5]: https://github.com/TheMaxMur/RS-Key/compare/v0.4.4...v0.4.5
[0.4.4]: https://github.com/TheMaxMur/RS-Key/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/TheMaxMur/RS-Key/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/TheMaxMur/RS-Key/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/TheMaxMur/RS-Key/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/TheMaxMur/RS-Key/compare/v0.3.10...v0.4.0
[0.3.10]: https://github.com/TheMaxMur/RS-Key/compare/v0.3.9...v0.3.10
[0.3.9]: https://github.com/TheMaxMur/RS-Key/compare/v0.3.8...v0.3.9
[0.3.8]: https://github.com/TheMaxMur/RS-Key/compare/v0.3.7...v0.3.8
[0.3.7]: https://github.com/TheMaxMur/RS-Key/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/TheMaxMur/RS-Key/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/TheMaxMur/RS-Key/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/TheMaxMur/RS-Key/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/TheMaxMur/RS-Key/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/TheMaxMur/RS-Key/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/TheMaxMur/RS-Key/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/TheMaxMur/RS-Key/compare/v0.2.8...v0.3.0
[0.1.0]: https://github.com/TheMaxMur/RS-Key/releases/tag/v0.1.0
