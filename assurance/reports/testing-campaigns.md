<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Testing roadmap using SQLite methods

This plan extends RS-Key's existing tests toward the methods described in
[How SQLite Is Tested](https://www.sqlite.org/testing.html) and
[TH3](https://www.sqlite.org/th3.html). The goal is measurable coverage of
decisions, independent checks of results, systematic failure injection and
repeatable testing of the delivered firmware. This is planned work, not a
claim that RS-Key has reached SQLite's assurance level.

SQLite reports 100% branch coverage and MC/DC for its core, with a narrower
scope than its whole repository. Its testing also includes independent
harnesses, combined input and database fuzzing, failure injection and tests of
compiled products. Those methods fit an authenticator after adapting the
inputs and failure model. SQL workloads and malloc failures do not directly
describe a firmware that has no heap.

## Current baseline

Measured on 2026-10-04 at `cc6757dd` on `develop`:

| Measurement | Result | Scope |
|---|---|---|
| Unit source lines | 38379/39591, 96.94% | Default host workspace, excluding `firmware` and `rsk-wipe` |
| Unit functions | 3244/3272, 99.14% | Same selection |
| Fuzz source lines | 20568/32545, 63.20% | Union of repository-source LCOV records, including vendored sources |
| Branch outcomes | 6509/7646, 85.13% | Pinned nightly, default host workspace before this slice's new cases |
| MC/DC | Unsupported by the pinned rustc | No percentage is established |

The unit run passed 3064 unique tests, with five existing ignored tests. All
52 fuzz targets were replayed; clean timed campaigns executed 99077751 inputs
without a crash. These execution counts measure different things.
[Testing](testing-evidence.md#host-tests) records the scopes and controls. The local
raw reports are in `target/coverage-100-20261004/`; they are not committed
release evidence.

After the first slice's four new tests, the isolated condition run passed 3068
unique tests plus the child-process repeat, with the same five ignored cases.
It recorded 38384/39591 lines (96.95%) and 6790/7975 condition outcomes (85.14%).
Its denominator contains 329 more outcomes than the older `--branch` run;
this is a different instrumentation mode, not a like-for-like improvement.
LargeBlobs itself reached 48/48 instrumented branch outcomes, up from 42/48, with identical
branch selection in both modes. Raw exports, calibration, feature closure and
residuals are in `target/coverage-decisions-20261004/`.

Existing checks already include stateful fuzzing, byte-level NOR power cuts,
command-level cut sweeps, Miri, cargo-mutants, TLA+/TLC, Kani, native and image
emulation, USB/IP, interoperability and device tests. Extend those facilities
rather than duplicating them. The [formal roadmap](../../docs/roadmap.md#where-the-work-is-going)
and [assurance matrix](../../docs/assurance-matrix.md) retain their own meanings.

## Scope and completion target

The first coverage scope is the production code in the host-testable firmware
crates, including transports, applets, storage, display and cryptography.
Report test fixtures and verification helpers separately while retaining the
current raw workspace report. Treat `firmware`, `rsk-wipe`, C/assembly backends,
vendored dependencies and each host-tool workspace as separate evidence
scopes. A host Rust percentage cannot stand for all of them.

The target is 100% reachable statement, function and branch coverage in each
declared core configuration, and 100% MC/DC of the instrumentable Boolean
decisions, starting with security decisions. MC/DC requires evidence that
each condition independently changes the decision. Merely taking both
branches or enumerating Boolean values is insufficient.

Preserve the raw percentages and list every residual. A proven unreachable
exit may be explained with its invariant and supporting evidence, but it
still remains in the raw report. A report with exclusions must label its
scope and show the exclusions. Unsupported instrumentation remains unknown;
it cannot establish a whole-core 100% claim. Do not remove defensive checks,
lower capacities or weaken assertions to meet a number.

## Implementation order

Phase 1 has calibrated condition instrumentation and separate raw reports for
the default workspace and seventeen feature profiles. Phases 2 through 7 have
additional authorization, recovery, fuzzing and delivered-image evidence;
their whole-scope criteria remain open. Phase 8 retains profile evidence in the
existing CI jobs, whose changes have only been exercised locally. The dated
results below identify their compiler, host and source selection. Mapping
warnings, unsupported MC/DC and device-only gaps remain visible limitations.
The latest default reports include the OATH preflight repair described below.
The eighteen ARM Linux reports in `sqlite-completion-20261006/` precede that
repair; the later `sqlite-autonomous-20261006/linux-profiles/` snapshot includes
it and the OATH recovery tests, preceding the display and command-boundary
fixtures. `sqlite-autonomous-20261006/linux-final-profiles/` includes the later
display and command fixtures, preceding the journal slice below. Each snapshot
retains its own source identity and raw maps.
`sqlite-autonomous-20261006/linux-recovery-profiles-retry/` completes all eighteen
profiles on the journal, passkeys, OpenPGP and PIN-pad recovery test inputs;
its source hashes match `coverage-recovery/`. The later Mac report,
`coverage-openpgp-final/`, adds PIN-boundary, boot and retained-rendering
fixtures. The shipping-image matrix below uses that later source selection.
The latest `sqlite-autonomous-20261007/linux-service-profiles/` snapshot completes
all eighteen profiles after the PIV cache repair and boot-failure fixtures. Its
source hashes match the Mac `coverage-service-faults/` report.
The later `sqlite-autonomous-20261007/attestation-recovery/linux-profiles/`
snapshot completes all eighteen after the F9 repair and fifteen new fixtures.
It matches `coverage-attestation-verified/`; a subsequent two-line fixture
comment clarification leaves executable tokens and line coordinates unchanged.

| Phase | Work | Depends on |
|---|---|---|
| 1 | Establish trustworthy coverage measurements | Current baseline |
| 2 | Cover branches and independent conditions | 1 |
| 3 | Extend systematic failure injection | 1; feeds 2 |
| 4 | Strengthen independent oracles and mutation tests | 2 and 3 |
| 5 | Extend fuzzing across commands, state and faults | 3 and 4 |
| 6 | Exercise build configurations and integration stress | 1; applies 2 through 5 |
| 7 | Verify the delivered image and resource limits | 3, 4 and representative configurations from 6 |
| 8 | Make the evidence reproducible in CI and before release | Incrementally from 1; completion after 2 through 7 |

The latest local completion boundary includes the
[2026-11-05 follow-up](#security-testing-follow-up-2026-11-05). Its source repair
and independence review were transferred from the detached `rs-key-wt-testing`
worktree at `a25b5de2` into this checkout. The maintainer requested no repeat
checks during transfer. Recorded gate passes belong to the testing worktree;
they are not a new gate run on the combined tree.

The later [whole-library MC/DC extension](mcdc-independence.md#whole-library-extension-2026-11-05)
runs eighteen source-instrumented host profiles and a final default with the
new tests. Fresh full gates passed on the final Rust tree on 2026-11-06,
with four host test threads for `check.sh`; the [verification record](mcdc-independence.md#verification)
qualifies the socket-test amendment and the default-parallel timing boundary.
Whole-core MC/DC remains incomplete: the native-source default retains 138
reviewed residuals and 79 source-scope limitations.
The [combined const/macro and worker follow-up](mcdc-expansion.md) supplements
the native scope with a fresh 4,255/4,399 host default after guarded `matches!`
expansion and a separate 29/31
compiled-condition worker campaign. Its raw residuals and fault/frontend
boundaries remain explicit. The
[residual annex](mcdc-residuals.md) preserves each missing vector and its
producer, profile, arithmetic, type, coupling or cryptographic boundary.

The [2026-11-06 source-decision extension](mcdc-source-decisions.md) adds the
reviewed frontend forms and measures all 42 feasible new ARM omissions.
Its 84 new firmware identities have 45 image-specific pairs and 39 explicit
source boundaries. Twenty new host tests close all 31 feasible new omissions:
the extended default has 4,806/5,029 pairs and 223 reviewed raw residuals
(144 earlier plus 79 newly exposed). The [fresh eighteen-profile matrix](mcdc-source-decisions.md#fresh-feature-matrix)
measures all 31 conditions in every profile, with separate vectors and residual
reviews. Earlier profiles do not inherit these pairs.
The [current-source completion review](mcdc-source-decisions.md#current-source-completion-review)
also reconciles all 107 declared frontend warnings, the PIN const/runtime codec,
current owned C/assembly sources and the complete firmware source inventory.
The firmware-directory union retains 675 conditions across configurations, including
13 real conditions outside the display-oriented manifest. Five laboratory
calibration keys are explicitly excluded. Measured pairs, compile-time checks and
source-bound exceptions remain separate; the raw reports retain their missing
conditions and incomplete flags.
The separate [target-library review](mcdc-source-decisions.md#target-specific-library-variants)
adds the ARM-only RSA return-code pair, checks its arithmetic and refusal canary,
and retains twelve release-elided debug-assert conditions without pair credit.

| Phase | Established | Remaining |
|---|---|---|
| 1 | Calibrated condition measurements and eighteen ARM Linux profiles; calibrated Supercov vectors with the existing compiler, const/EC adapters, firmware image campaigns and the current-source inventory review | Compiler-native whole-binary MC/DC, dependency internals, timing/layout equivalence and physical-device correspondence remain separate; frontend warnings and raw residuals remain declared |
| 2 | The original 996-outcome/27-group review and eighteen-profile audit; all six selected security groups have tool witnesses, real OpenPGP PW1/PW2 pairs and an explicit FIDO UV coupling argument; the extended default closes all 31 feasible new host conditions, and firmware source identities retain measured evidence or explicit current-source dispositions | Literal whole-core 100% remains unestablished; the [source-decision report](mcdc-source-decisions.md), [MC/DC report](mcdc-independence.md) and [residual annex](mcdc-residuals.md) retain raw counts, scopes, coupling and producer assumptions separately |
| 3 | Persistent write histories plus the bounded read/erase/program, damaged-record, exhaustion, readback and silent-mutation matrix below, now including the selective `Silent` medium, its store read-back oracle, the correlated `Torn` medium (a torn write and the read that answers it), and the 2026-10-21 silent-write-with-refused-read-back and second-cut-during-recovery compositions; the 2026-11-04 slice adds v2 import/rekey/compaction histories with correlated read/write/erase and cut compositions; owner replay and selected NOR byte sweeps include interrupted recovery; the 2026-11-05 repair fixes read-error and incomplete-walk handling in the power-cut oracle | Semantic record-loss detection beyond the current CRC/legacy formats, further correlated-fault histories and longer retained campaigns remain open; the bounded matrix does not close the whole phase |
| 4 | Semantic controls through host, fuzz, Miri and image runners; the 2026-10-11 critical slice below adds independent crypto boundaries and destructor observations; the 2026-10-12/14 whole-core shard closure below dispositions all 10 887 desired occurrences with no pending survivor | Device C/assembly mutation execution and resource/timing equivalence remain separate obligations |
| 5 | Independent OATH positions, journal histories, 576 OpenPGP and 288 F9 command/state/fault inputs, plus the 11 cross_applet capability-gate and 6 fs_ops stateful seeds of the 2026-10-14 slice below, replayed through the shipped targets under Miri; the 2026-10-21 slice adds 53 `power_cut` seeds for the credential/config/PIV/reset drivers, 10 `authenticated_store` v2 seeds, and the `cross_applet` OATH record-lifecycle oracle with its 97-byte seed (replayed under Miri); `scripts/fuzz/fuzz-union.py` makes the union reproducible and the 2026-10-15 campaigns remeasure it at 23062/36301 (63.53%, `default`) and 22699/36182 (62.74%, `flavours`); the 2026-11-04 slice adds the `TOK1` token spend/revocation oracle, the OATH SET CODE/VALIDATE HMAC oracle, 18 v2 lifecycle/fault histories and two-hour campaigns per target; the 2026-11-05 worktree completes two-hour campaigns for `power_cut` and `fs_ops` | Further stateful-surface coverage and the open-ended retained campaign remain, while the finite two-hour campaign queue for the five named targets is complete |
| 6 | Eighteen current host-profile maps with finite source-bound residual reviews, including storage v2; fourteen ordinary release-flavour builds with thirteen image protocol passes; the 2026-10-15 host-tool slice adds argument, transport-failure and machine-readable-output contracts for tools/tui, tools/emu and the Python CLI, reported separately; selected real-device suites passed on the 4 MiB RP2350 A2 board on 2026-11-05 | Other declared device/configuration scopes and host interoperability beyond the recorded board setup |
| 7 | Optimized partitioned images, real presence/CANCEL, resource controls and independently checked crypto; the 2026-11-05 full image laboratory passed, the 2026-11-06 unoptimized laboratory passed basic differential/residue, ML-DSA-87 stack and all interrupted-write points, the 2026-11-07 Rust-O0 follow-up passes all 119 original operation labels under its recorded domain profile, and selected physical crypto/residue/TrustZone and secure-boot observations are recorded | Desktop mouse verification, device C/assembly mutation/resource evidence and the remaining silicon-only measurements |
| 8 | Local runner controls and source-bound reports; fresh full gates passed in the main checkout on 2026-11-06 after integrating the repair, review and final test additions | Actual CI execution and same-revision release evidence |

## Phase 1 Establish trustworthy coverage measurements

Start with `rsk-fido` authorization decisions, then `rsk-fs`/`rsk-store` and
USB transports. Probe the existing pinned nightly shell and installed
`cargo-llvm-cov` for branch and MC/DC support. The upstream tool documents
`--branch` and `--mcdc` as unstable; rustc's condition instrumentation is not
by itself an MC/DC result. Verify the actual pinned versions before choosing
a command. A toolchain change is a separate maintainer decision.
[cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov) and the
[Rust coverage options](https://doc.rust-lang.org/unstable-book/compiler-flags/coverage-options.html)
describe the available mechanisms, not what our pinned shell has proved.

The 2026-10-04 probe used rustc `1.98.0-nightly` (`61d7280f3`, LLVM 22.1.6)
and `cargo-llvm-cov` 0.8.5. `--branch` compiled and recorded branch outcomes.
`--mcdc` failed at compilation: this rustc accepts `block`, `branch` and
`condition`, but rejects `mcdc`. Rust removed the incomplete implementation
in [rust-lang/rust#144999](https://github.com/rust-lang/rust/pull/144999).
The tool still exposing the flag is not evidence that its compiler supports it.

For a returning `a && b`, `--branch` counted only the first operand; setting
`RUSTFLAGS='-Z coverage-options=condition'` counted both. The calibrated pairs
were `(true, true)`, `(false, true)` and `(true, false)`: 4/4 outcomes with all
three, 3/4 after omitting the scope refusal, and 4/4 after restoring it.
Condition outcomes remain distinct from MC/DC: their aggregate counts do not
record the independence of each condition in every production decision.

A separate language-shape probe executed every `match` arm, both `?` exits
and empty/nonempty `for` iterations. It recorded 16/16 lines and 20/20 regions
but zero branches. Those constructs need region/exit checks and semantic
oracles in addition to the reported condition counters. Neither a 0/0 subtotal
nor 100% of instrumented outcomes establishes complete decision coverage.

For each measurement, save the source SHA, target, compiler and LLVM versions,
feature closure, commands, file selection, covered/total counters and raw
JSON/HTML. Keep profile outputs isolated; combine only compatible coverage
maps. Separate source lines from generic instantiations and explain missing
or unsupported decisions. Publish per-crate and per-profile results before
any union, so a large crate cannot hide an untested small one.

**Done when:** a known compound decision has nonzero branch and MC/DC counters
where supported; omitting a case removes the expected counter; the restored
suite restores it. A full host baseline is reproducible with an explicit
list of unsupported constructs and residuals. Missing profiles and zero tests
are reported as missing evidence rather than success.

### MC/DC decision recorded on 2026-10-08

**Status on 2026-10-08: decision recorded; implementation deferred.** That change
recorded the method and acceptance criteria without adding instrumentation,
tests, tools, dependencies, compiler pins, gate rows or CI jobs. The
[2026-11-05 follow-up](#security-testing-follow-up-2026-11-05) started the scoped
review, now [transferred into this checkout](mcdc-independence.md). Phases 1
and 2 remain open on their MC/DC criteria.

The selected route has two steps. First, review independence pairs for named
security decisions using existing command tests and bounded proofs. This can
establish evidence for individual decisions without changing the compiler.
Then evaluate compiler-generated MC/DC in an isolated host coverage build
before considering wider adoption. Witness is also a candidate for a separate
Wasm pilot under the scope restrictions below. A repository-wide measurement
must come from a calibrated instrumenter with an explicit decision inventory; handwritten
predicate copies and summed condition counters cannot supply that percentage.

The compiler route remains blocked, independently of the report flag: the retained local
probe rejects `mcdc` in `coverage-options`. Upstream has an
[accepted goal to restore maintained MC/DC support](https://goals.rust-lang.org/2026/mcdc-coverage-support.html),
which is a development plan rather than evidence that our pinned compiler
supports it. The [GNATcoverage Rust workflow](https://docs.adacore.com/gnatcov-docs/gnatcov/cov_rust.html)
also delegates instrumentation to rustc and targets GNAT Pro for Rust;
compatibility with our toolchain is not guaranteed. That manual warns that
requesting MC/DC analysis on insufficiently instrumented inputs can miss
violations, and lists source-location, macro and pattern-matching limitations.

On 2026-11-05, [Supercov source instrumentation](mcdc-independence.md) supplied
scoped measurements with the existing stable compiler. It is adopted for the
six selected security groups, with a retained anonymous-constant fix in the
external tool. Its reports, source scope and coupled-condition dispositions
do not establish compiler-native or whole-core MC/DC.

| Option | Decision | Reason |
|---|---|---|
| Existing tests with reviewed independence pairs | First step, for a declared security subset | Reuses the actual Rust command paths and establishes a reference for a later instrumenter |
| Supercov 4.22.0 source probes | Adopted on 2026-11-05 for the selected security decisions | Calibrated vectors and pairs, command-path test additions, explicit UV coupling, and a small external-tool fix; [results and reproduction](mcdc-independence.md) |
| Floyd 0.2.9 over MIR and condition counters | Pilot completed on 2026-11-05; rejected for adoption | [The pilot](mcdc-floyd-pilot.md) reproduces false independence, merged evaluations, omitted decisions and failures on the selected RS-Key MIR |
| Maintained upstream rustc MC/DC with cargo-llvm-cov/LLVM | Preferred automatic measurement route when available and calibrated | Keeps decision identity and evaluation tracking in the compiler; availability must be verified |
| GNATcoverage with a compatible Rust compiler | Alternative pilot if available | Evaluate compiler compatibility, licensing and CI availability before adopting it; an analyzer alone cannot instrument our current binaries |
| Witness on separately compiled Wasm libraries | Additional pilot candidate, not the Rust-source measurement route | Reconstructs post-codegen decisions from Wasm branches and debug information; source and ARM correspondence must be established separately |
| Historical nightly, a local rustc fork or a new custom instrumenter | Not selected | Adds compiler maintenance or a second decision parser to this task; supporting macros, cfg and evaluation order is substantial work |
| Clang MC/DC for C components | Separate future scope | [Clang's source coverage](https://clang.llvm.org/docs/SourceBasedCodeCoverage.html) instruments its own frontend; its MC/DC support does not establish coverage of Rust decisions |

**Criterion and scope.** Use masking MC/DC as the target for Boolean decisions,
with Rust's short-circuit semantics preserved. Retain stricter unique-cause
pairs when available, but identify the criterion in each report and never mix
variants in one percentage. The [MC/DC variant definitions](https://docs.adacore.com/gnatcov-docs/gnatcov/cov_source.html#mcdc-variants)
distinguish changes confined to the target condition from changes in other
conditions whose influence is masked. A skipped operand is recorded as `-`,
not as false or as an observed value. A claimed masking pair needs an explicit
explanation of why other varying or skipped operands cannot explain the
decision change.

Start with FIDO PIN/token permissions, RP binding and expiration; PIV/OpenPGP
PIN and grant gates; presence/CANCEL ownership; and storage commit/read-back
decisions. Include Boolean expressions returned or assigned by helpers, not
only `if` conditions. Follow the exact compiled profile and distinguish each
condition occurrence, including repeated or coupled predicates. Constants,
coupling or state invariants may make an independence pair infeasible: retain
the reason and proof as a separate disposition, never as an executed pair.
Pattern matching, `?`, iteration, macros the tool cannot map, device glue and
C/assembly require their own scope and exit evidence until actually supported.

For each reviewed decision, the future evidence must retain:

- Its source span and content hash, enclosing function, compiler, target and
  feature closure; the expression tree and its atomic condition occurrences.
- The real test inputs and starting state, evaluated operand outcomes and
  decision result for each execution, the selected pair for each condition,
  and any masking or feasibility argument. Separate evaluations must not be
  stitched into a synthetic vector.
- Assertions for status, protected effects, persistent state and grant/retry
  transitions. Final status alone does not identify which internal guard fired;
  the test-to-operand and test-to-decision mapping needs source review or proof.
- Separate results for witnessed conditions, untested feasible conditions,
  infeasible pairs and unsupported decisions. A hand-reviewed subset stays a
  scoped independence report; it does not establish native whole-core MC/DC.

The review uses the existing implementation rather than a copied Boolean model
as its only oracle. Future observation must evaluate each operand only where
the original code evaluates it, and exactly once. It must preserve side effects,
early exits and evaluation order; it must not call a skipped predicate to fill
a trace. These observations belong to a test build, with no deployed tracing
or secret bytes in the evidence.

**Future pilot acceptance.** Begin only when implementation is requested. First
calibrate the chosen tool on conjunction, disjunction, mixed operators,
negation, short-circuit calls with side effects, repeated/coupled conditions,
constants, macros, generics and relevant cfg variants. Include a control suite
with all condition outcomes and both decision results but a missing independence
pair; it must remain incomplete. Removing a necessary witness must expose the
specific missing obligation, and restoring it must restore the result. Empty
MC/DC maps, absent instrumentation, missing traces and unsupported constructs
must be visible gaps, not successful zero-obligation reports.

Only after calibration, compare a small security slice with the reviewed pairs
and the ordinary host suite on the same sources. Retain binary and trace hashes,
raw maps, unsupported constructs, source correspondence, runtime and memory
cost. Change main toolchain pins or the gate only as a separately authorized
step. Until then, preserve the current raw condition reports and continue the
other roadmap phases. The later Supercov measurement covers the declared
security subset and later host-library profiles; whole-core MC/DC remains incomplete.

**Witness assessment.** The read-only review of
[pulseengine/witness at `f3c70b7fed95`](https://github.com/pulseengine/witness/tree/f3c70b7fed95a9d3a704e8bb6d940cd49b38de60)
found an existing Wasm instrumenter, per-evaluation traces, pair reports and a
separate checker. Its [documented scope](https://github.com/pulseengine/witness/blob/f3c70b7fed95a9d3a704e8bb6d940cd49b38de60/docs/concepts.md)
is post-codegen: optimization can merge source conditions or replace their
branches with arithmetic. Source-line attribution alone does not establish
the original expression tree. The [checker](https://github.com/pulseengine/witness/blob/f3c70b7fed95a9d3a704e8bb6d940cd49b38de60/crates/witness-mcdc-checker/src/lib.rs)
checks supplied rows and outcomes; that does not by itself validate the
instrumenter, decision reconstruction or correspondence with our ARM image.
Its variant labels also need comparison with the criterion chosen above.

A future Witness pilot would compile an unchanged, declared library subset
for Wasm and compare its results with ordinary host tests and reviewed source
pairs. Record the different target and cfg closure. Require controls for fused
conditions, arithmetic-only decisions, branch polarity, multiple decisions on
one line, inlining/macros, repeated evaluations and damaged or incomplete traces.
Do not accept `0/0` when an intended source decision disappeared. Keep Wasm
post-codegen coverage separate from Rust-source MC/DC and ARM image evidence.
The tool is a candidate, not an adopted dependency; this review installs and
executes nothing, and makes no compatibility or qualification claim for RS-Key.

## Phase 2 Cover branches and independent conditions

Work in this order: authorization and PIN/token invalidation; retries and
reset; storage recovery and commit ordering; CTAPHID/CCID ownership, chaining
and cancellation; applet policies; trusted display; cryptographic validation;
remaining codecs and utilities. Use public command paths wherever they are
the security boundary, with private helpers covered as supporting tests.

For each compound guard, hold the other conditions at values that permit the
operation and change the condition under test. Assert the returned status,
the protected effect and required failure transitions, including retry
consumption and grant invalidation. Include time boundaries,
capacity boundaries, short outputs and each error-return path. Add tests to
the existing sibling test files; do not refactor production code just to make
its private guard easier to call.

Review uncovered lines and unexecuted functions individually in each declared
profile. Classify real missing cases, invariant-unreachable exits, compile-time code and test
helpers. Use existing tests or bounded proofs to support an unreachable claim.
Do not turn every residual into an exclusion.

**Done when:** every reachable branch and function in the declared core scope
is exercised, and every supported Boolean decision has MC/DC evidence. The
critical subset reaches that bar first; it does not establish completion for
the rest. Every residual has a location, reason and evidence, and raw totals
remain visible.

## Phase 3 Extend systematic failure injection

Extend `rsk_fs::cut::sweep`, the storage doubles and `power_cut` over the real
store backend. For every persistent command, vary the failure position through
reads, writes, erases, compaction, commit and recovery. Cover one-shot and
latched faults, corrupt/truncated records, storage exhaustion and failed
read-back. Explicitly model a backend that reports success without applying a
write where the command relies on verification.

After each interruption, reconstruct the store with fresh caches and check
the committed state. Then interrupt recovery itself, reopen again, and verify
that the second recovery remains safe. Exercise upgrades from older supported
record layouts, migration, reset, counters, credentials, attestation, OTP
updates and backup/rekey. Use each operation's contract: some operations
require atomic old-or-new state; accepted non-atomic operations need their
own documented invariant.

For this no-heap firmware, allocation-failure analogues are exhausted bounded
buffers, full stores and unavailable services. Also inject crypto, presence
and panel failures where existing traits support them. A failed read must not
silently turn into an absent secret or a newly provisioned identity.

**Done when:** each persistent command has an explicit recovery oracle and
bounded cut sweep; both torn and completed cases are reached. Combined failure
and recovery scenarios preserve the command's security and durability
contract. Omitted commit/read-back protections are caught by the real suite.

## Phase 4 Strengthen independent oracles and mutation tests

The 2026-10-11 critical host slice is recorded in
[testing](testing-evidence.md#critical-policy-and-cryptographic-mutations-2026-10-11).
It covers the complete current semantic co-mutant roster and the declared host
crypto libraries, with independent boundary vectors and live destructor probes.
Device-only wrappers and resource-only changes retain explicit dispositions;
this slice is not a whole-core or silicon mutation-closure claim.

Keep crypto reference vectors and independent implementations, storage shadow
models, protocol specifications and native/image comparisons as distinct
oracles. A round trip through one implementation is useful but insufficient
when both directions can share the same defect. Add checks of status, output,
side effects, permission lifetime and persistent state to existing scenarios.

Use specification vectors and applicable OpenSK, SoloKeys, pico-fido and
OpenPGP cases already present in the repository. Add genuinely missing cases
with source and licence attribution. Check the private Go conformance runner's
licence before redistributing its code. Keep upstream assertion disagreements
visible under the existing divergence policy; repairing a harness failure
does not authorize weakening its assertion. Hardware comparisons against a
YubiKey remain a separate, explicitly authorized lane.

Run `scripts/mutants/mutants-container.sh` on changed production lines and the existing full
weekly shards. Prioritize weakened authorization conjunctions, omitted wipes,
wrong counter updates, wrong errors and interrupted commit ordering. Classify
every survivor as a missing oracle, equivalent mutation or unsupported run;
compile failures are not kills. Read the assertion that failed and confirm its
direction. Reuse `scripts/mutants/mutants-accepted.txt` and the existing co-mutant
apparatus for justified survivors and model/code comparisons.

Extend Kani and TLA+ evidence where a finite invariant or sequence property
benefits from it. Keep bounds, code correspondence and compiled configurations
explicit. Formal evidence supports the tests; it does not supply an unmeasured
coverage percentage or a whole-firmware theorem.

**Done when:** every critical policy has an oracle that catches its relevant
semantic defects, all supported non-equivalent critical mutations are killed,
and remaining survivors have reviewed reasons. The actual test/fuzz runner
fails on selected controls and passes after byte-identical source restoration.

## Phase 5 Extend fuzzing across commands state and faults

Extend `fido_session`, `cross_applet`, `fs_ops` and `power_cut` first. Generate
command sequences together with initial persistent state, fault positions,
clock advances, cancellation, SELECT and reboot. Include valid authenticated
sequences so deeper states are reached, then vary tokens, permissions, channels
and corrupt state. Exercise successful and refused operations deliberately.

Use semantic oracles from phases 3 and 4 throughout the sequence. Check
authorization, atomicity, recovery, counters, output bounds, cleanup and
agreement with an independent model, rather than only absence of crashes.
Add seeds for branch gaps with known preparation paths and replay them under
Miri when supported. Promote every real finding to a minimized deterministic
regression and retained corpus input with provenance.

Measure throughput, runtime, memory and coverage progress before allocating
longer campaigns. Report per-target and per-profile coverage, plus the union.
Fuzzing must reach its declared input surface, but a target need not reach all
source lines reachable by unit tests. Keep authentication, configuration and
invariant restrictions visible in its residuals.

`scripts/fuzz/fuzz-union.py` makes the union reproducible: it reads
`fuzz/coverage/*/coverage.lcov`, keeps repository sources (`crates/`,
`firmware/`, `third_party/`, `tools/`), unions each distinct `(file, line)` once
— covered when any target counted it above zero — and prints the number, its
per-root breakdown and the run's `config.txt` / `source-commit.txt`. It excludes
what `fuzz-coverage.sh`'s filename filter already drops (harnesses, registry and
stdlib) and, by the repository-root rule, a git dependency's checkout too;
vendored `third_party` sources stay in. A fresh local `default` campaign over
all 53 targets at source commit `d2b0c13a` measures
**23062/36301 = 63.53%** (crates 21490/32983, 65.15%; third_party 1572/3318,
47.38%), with the per-target reports retained under `fuzz/coverage/`. The
2026-10-04 `cc6757dd` baseline recorded 63.20% over a smaller tree (32 545
repository lines) under the same method; the denominators differ, so this is the
current-tree remeasurement rather than a re-derivation of the old percentage.
The `flavours` profile reran at `a2e13197`: **22699/36182 = 62.74%** (crates
21127/32864, 64.29%; third_party 1572/3318, 47.38%). Its denominator is smaller
because the flavours build compiles fewer lines; the two maps are incompatible
and are not combined.

A bounded retained campaign on 2026-10-15 ran the four stateful targets over
their accumulated corpora at `a2e13197`, ten minutes each (`-max_total_time=600`,
the target's dictionary where one exists): `fido_session` 252 620 executions at
420/s (+1 169 corpus units, final cov 7 820), `cross_applet` 608 532 at 1 012/s
(+3 758, cov 4 910), `fs_ops` 3 884 771 at 6 463/s (+1 073, cov 585) and
`power_cut` 72 663 at 120/s (+427, cov 8 896), peak RSS 556–677 MB across the
four. No new crash, leak or slow-unit artifact appeared (every entry already in
`fuzz/artifacts/` predates the run); the corpora grew from 4 252/5 791/3 169/6 792
to 5 179/8 385/4 153/7 186 files and stayed local, as they are gitignored. The
log is `target/fuzz-retained.log` beside the pre-run counts. This exercises the
retained-corpus path and records throughput; it is bounded, not the roadmap's
open-ended retained campaign.

**Done when:** the stateful targets reach their intended privileged and failure
paths, their semantic oracles kill controls, and their saved corpora replay
deterministically. Long runs retain artifacts and accumulated corpora. The
current 63.20% union is remeasured; target counts or execution totals alone do
not establish completion.

## Phase 6 Exercise configurations and integration stress

Take the build inventory from `firmware/Cargo.toml`, `nix/firmware.nix`, board
presets and the existing assurance matrix. Measure supported configurations
separately, including security profiles, display/headless, relevant crypto and
large-blob options. Use actual per-crate feature closures. The current fuzz
`flavours` union does not prove every individual profile or feature interaction.
Assert observable behavior that confirms the intended branch is compiled and
executed. Reuse equivalent configurations only with evidence.

Run the relevant native and image protocol cases across the declared build
scope. Cover fragmented and pipelined traffic, channel contention, CANCEL,
disconnect/reconnect, timeouts, simultaneous applet requests and USB service
during RSA core1 work. Stress store capacity and compaction using the real
limits. Exercise Linux and macOS hosts; classify Windows/device interoperability
separately where automation is unavailable.

Measure `tools/emu`, `tools/tui`, the Python CLI and test runners in their own
workspaces. Include invalid arguments, transport failure, cancellation and
machine-readable output contracts. These reports must not be folded into the
firmware core percentage.

**Done when:** every declared shipping configuration has applicable tests and
separate results, with gaps and equivalent builds visible. Stress cases have
bounded completion and observable state assertions. No union build or skipped
hardware case is presented as coverage of an untested configuration.

## Phase 7 Verify the delivered image and resource limits

Extend the existing image laboratory and USB/IP checks to execute the release
ELF with its real partition table, worker sequencing, USB stack and core1.
Replay representative command histories through both native and image
backends. Compare protocol meaning and persistent effects; verify randomized
crypto results independently instead of normalizing away meaningful failures.
Run instrumented and ordinary optimized builds against the same contracts.
Where portable and device-specific crypto paths differ, run known vectors
through both and check results independently. Include ordinary unoptimized
builds to expose differences caused by optimization.

Complete the stack and secret-residue matrix for FIDO, PIV, OpenPGP, OATH/OTP,
backup, reset and key generation, including errors and cancellation. Preserve
the existing crypto-size, core1, upgrade, power-cut, PICOBOOT and MSC checks.
Add deterministic resource and latency bounds after measuring stable baselines;
avoid wall-clock assertions whose result depends on parallel test load.

Emulated OTP changes and health faults are laboratory inputs. Emulator results
do not prove silicon behavior, entropy quality, physical timing or physical
attacks. Keep real-board measurements and official FIDO/pico-fido case-ID
comparisons separate, with their exact build, profile, tool version and pending
outcomes. Hardware writes require the maintainer's explicit instruction.

**Done when:** applicable histories pass on the delivered image, including
reload/reboot and boot transports; resource/residue checks have positive
controls. Device-only gaps remain explicitly marked. Selected image defects
are detected by the integration runner, not only a host helper.

## Phase 8 Reproduce the evidence in CI and before release

Extend the existing workflows and runners. Keep a fast PR lane for host tests,
critical decision cases, deterministic corpus regressions, native/image smoke
tests and the existing fast proof tier. Keep daily coverage, fuzzing and Miri;
use the weekly lane for full mutations, formal runs, configuration sweeps,
compound failures and longer stress. Allocate jobs after measuring costs so
the merge gate remains usable.

Keep raw coverage artifacts, profile results, corpus provenance, actual run
counts, unsupported cases and survivor reasons tied to the source SHA. Measure
stable Linux baselines before tightening existing thresholds; the macOS raw
percentage is not an interchangeable Linux floor. Demonstrate detection
through the actual workflow command with a known defect and with missing
evidence, then restore and observe success. Timeouts and infrastructure errors
are incomplete runs, not product passes or semantic mutation kills.

A continuously running fuzz worker is a later deployment option after corpus
persistence and cost measurements. Scheduled CI is not evidence of 24/7
fuzzing. Any future worker must archive minimized findings and retain its
corpus, with periodic deterministic replay in the repository's ordinary tests.

Before release, run the applicable fast and deep suites on the same source
revision and record the exact delivered artifacts. Use the existing
`scripts/check.sh`, `scripts/check-assurance.sh` and release evidence process.
No additional gate registry or numeric test-count pin is required by this
plan. Changes remain local until the maintainer chooses to publish them.

**Done when:** the configured CI rows have actually run on the implementation
revision, a saved report can be reproduced, and every declared release scope
has a verdict or a visible gap. The methods are comparable to SQLite only
within those completed scopes; open phases prevent a project-wide claim.

## First implementation slice

Start with phase 1 on FIDO authorization, storage and transport decisions.
Produce the branch/MC/DC feasibility result and a full branch baseline before
choosing additional thresholds. Then pair each critical gap with its command
test and a semantic mutation, beginning with authorization conjunctions, failed
storage read-back and cancellation ownership. This gives a measurable first
result without changing firmware behavior or duplicating the test apparatus.

The first CTAPHID control relaxed broadcast validation so a continuation frame
was silently ignored instead of refused. The old full USB suite passed all 97
tests with that defect. The new case failed with `None` where
`ERR_INVALID_CHANNEL` was required; after byte-identical production-source
restoration, all 98 USB tests passed. The same case checks that a refusal
preserves the owner's partial request and that its proper continuation still
completes. A development compile error is retained separately and is not a
mutation kill. `mutants-all.sh --in-diff HEAD` selected no production mutants
because this slice changes only test files under `crates/`.

LargeBlobs cases add duplicate-map-key refusal, a protocol-only read parameter,
an oversized write fragment, a zero declared length, repeated continuation
length and continuation overrun. They preserve the stored array on refusal and
complete an authenticated transfer after refused continuations. These tests
exercise existing behavior; neither firmware behavior nor its version changes.

Both gate layers were checked on this slice through composed runs: repair the
failed row, retest the changed cases, then execute rows the first run did not
reach. Formal citations were moved to the unchanged USB tests' new locations.
A pre-existing cold-boot test was missing from the token ledger at `cc6757dd`
as well as in the working tree; it is now registered as test-only, with the
existing gate readings refreshed. Fraction and owner-binding controls now
check current values and owner uniqueness rather than stale total counts.
Disabling fraction matching or owner deduplication failed the intended
assertions, and the ordinary runners passed afterward. No gate was added or
weakened. The next cases target ClientPIN authorization and storage residuals;
the instrumentation limitations above still prevent closing phase 1.

## ClientPIN and store slice

The next seven tests cover missing set/change authorization, legacy token
permissions (including bits above the permission byte), skipped or duplicate
mandatory map keys, PIN text boundaries and failures of either local retry-counter
write. Refusals preserve the PIN/session or the spent budget, with clean controls
showing that the PIN remains usable. These are default and strict-profile host
tests of existing behavior, not changes to the firmware.

The real `SeqStorage` tests run all four combinations of main/counter read
availability. A failed main walk must still yield the healthy counter partition,
and global completion requires both walks. A second case fails one flash program
at each of the first 32 program positions during compaction; it checks the error,
filler removal, live records after remount, an unchanged counter partition and a
successful recovery lap. This is a selected program-failure sweep, not every
power-cut position or a simultaneous-fault proof.

Three semantic controls compiled and survived the previous complete package
suites. The new cases failed in the intended direction: a forbidden legacy
request issued a token, a healthy partition's key was omitted and an interrupted
lap left a live filler (at program budget 3). Production sources were restored
byte for byte and the ordinary suites passed afterward. Compile errors from
developing the test fixture are separate diagnostics, not mutation kills.

The same scoped condition measurement increased ClientPIN from 210/234 to
215/234 outcomes (91.88%), and `rsk-store/src/lib.rs` from 12/14 to 14/14 outcomes
and from 85/88 to 88/88 lines. `rsk-fs/src/fs.rs` remains at 82/88 outcomes in the
raw file summary. These are instrumented source-file subtotals; they do not
establish exhaustive control-flow coverage or coverage of the vendored backend.
Raw before/after JSON, the test-only workspace report, HTML, control logs and source
identity are retained in `target/coverage-clientpin-store-20261004/`.

An eighth case combines a pending forced change with a failure at each flash
read of an authenticated change to the current PIN. It reproduced a real defect
at `cc6757dd`: failure of the fifth EF_PIN read accepted the unchanged PIN and
cleared the policy flag. The verifier comparison now propagates unread storage
as `CTAP2_ERR_OTHER`, preserving the pending change. The automatic read sweep
passes after the fix; it does not hard-code the number of reads. Existing PIN
records remain compatible, and the firmware version is `0x0A8C`.

The final condition report in `target/coverage-clientpin-store-fix-20261004/`
passed 3076 unique tests plus one child-process repeat, with five ignored cases:
38398/39598 lines (96.97%) and 6797/7975 outcomes (85.23%). MC/DC support and
the SDK mapping warning remain unresolved. The TLA+ models were not extended to
prove this storage-read failure; their code references were updated, while the
new command-level regression supplies the evidence for this fix.

## Further ClientPIN and recovery decisions

Eight more tests cover an omitted `pinHashEnc` without spending retries or
replacing a token, each runtime-enabled complexity family over both PIN
protocols and the local pad, missing/short/oversized verifiers, the legacy
one-byte minimum-PIN record and failed local migration of a legacy seed. The
seed test separates a refused append from corrupted authentication data: a
latched write fault alone would hide a missing migration-error guard behind
the later retry-reset failure. Restoring the medium and remounting permits
the correct PIN and recovers the original seed.

Metadata reservation failures preserve all existing records without a backend
write. A failed scrub followed by two marker-write failures retries across
fresh mounts, preserves live data and stops retrying only after the marker
lands. This is a command-level fault double, not a NOR power-cut proof. CCID's
header encoder leaves short buffers untouched and preserves the body. A new
Kani harness checks arbitrary fields and bytes in a twelve-byte buffer, all
slice lengths through that bound, with three reached cover scenarios.

Two compiled semantic controls survived the previous default FIDO suite and
failed the new assertions: skipping the denylist accepted `159753`, and
ignoring a seed-migration error authorized local verification over corrupted
seed authentication data. Production sources were restored byte for byte.
These controls do not claim that every existing build profile missed them.

The unchanged default-host condition scope passed 3084 unique tests plus one
child-process repeat, with five ignored cases. It recorded 38399/39598 lines
(96.97%) and 6805/7975 outcomes (85.33%). ClientPIN increased from 215/234 to
222/234 outcomes (94.87%), and CCID from 31/34 to 32/34 (94.12%). Fs remains
82/88 in the raw summary, although every merged branch coordinate has both
outcomes; that diagnostic does not replace the raw counter. MC/DC remains
unsupported and the 27 SDK mapping warnings persist. Raw reports, controls
and proof logs are in `target/coverage-decisions-next-20261004/`. No firmware
behavior, coverage exclusions or coverage floors changed; fuzz coverage is unchanged.

## Credential codec and combined recovery slice

Eleven more tests cover every short record/output/scratch length at the selected
credential boundaries, invalid resident IDs and oversized cached points, serial
source bounds, truncated trailers and authenticated malformed CBOR or UTF-8.
Credential-management refusals preserve the authorized enumeration, token and
store; oversized authenticated subparameters cannot update or delete credentials,
and short or zero-count records do not enter the returned lists. Positive controls
still decode, enumerate and authenticate valid records.

Two cases sweep command-level mutation faults in both an operation and its first
recovery attempt, then remount and recover on a healthy medium. Deleting either
one of two credentials for an RP or the last credential for another RP preserves
every unrelated raw credential byte and reconciles RP counts. Legacy RP sealing
preserves both domains and hashes, re-arms the scrub and becomes idempotent. The
latched `Snap` faults are not byte-level NOR power cuts or proof that obsolete
cleartext has already been erased.

Two compiled semantic controls survived the previous default FIDO suite. Removing
the mandatory first-map-key guard failed the new exact error assertion; removing
the cached-point bound accepted a point one byte too long. Production sources
were restored byte for byte. These controls do not establish that other build
profiles missed the defects.

A Kani harness checks five-byte, definite two-field maps with symbolic first key
and subcommand in `0..24`, followed by either a duplicate subcommand key or a
protocol key. It proves the corresponding refusal or parsed subcommand, with
unwinding assertions enabled at bound 3. Two helpers assert their unreachability
for this alphabet rather than replacing reachable parser behavior. The harness
passed with zero of 337 failed checks and all three source cover scenarios
reached (three of four generated properties satisfied). Removing the first-key
guard failed the error assertion and both unreachability assertions. Earlier
attempts timed out and are retained as diagnostics. This proves the declared map
shapes, not arbitrary CBOR, authorization or independent-condition coverage.

The same default-host condition scope passed 3095 unique tests plus one child
repeat, with five ignored cases. A fresh build recorded 38411/39598 lines
(97.00%) and 6819/7975 outcomes (85.50%): twelve more lines and fourteen more
outcomes. Credential codecs increased from 141/180 to 150/180 outcomes (83.33%),
and credential management from 121/147 to 126/147 (85.71%). Reusing the previous
build directory produced 113 mapping warnings; an empty build directory restored
the known 27 SDK warnings and reproduced the totals. The underlying SDK mapping
limitation and unsupported MC/DC remain open. Raw reports, controls and proof logs
are in `target/coverage-credentials-20261004/`. Firmware behavior, exclusions and
coverage floors are unchanged; existing Kani roster floors now include the new
harness and its covers. Fuzz coverage is unchanged.

## OATH and OpenPGP PIN persistence decisions

Eleven cases extend the command paths around stored PINs and retry counters.
OATH VERIFY and CHANGE refuse a rejected or silently dropped retry write, a
short read-back and a read-back with the wrong counter. Each refusal closes
standing authentication, retains the verifier and keeps the password safe
closed; a healthy retry still opens the unchanged credential. Invalid stored
PIN lengths are not comparisons. If a correct VERIFY cannot re-arm the scrub,
it retains the old verifier and the charged attempt rather than superseding
that verifier under the latched marker; a later healthy attempt migrates it.

OpenPGP refuses missing retry slots, short or absent retry maxima, empty
read-back at the last retry and malformed verifier records. The tests distinguish an
uncharged record fault from a correct comparison whose retry reset failed.
RESET RETRY without a new PIN preserves the standing admin session and records.
An RC or admin DEK copy that does not open cannot replace PW1 or RC. A healthy
DEK load can defer stale-stage retirement when the scrub re-arm is refused,
then retire the stage on a later healthy load without changing the active DEK.

Two compiled controls survived the previous default applet suites. Removing
OATH's read-back length equality or OpenPGP's addressed-counter length guard
made a correct PIN authorize after a short read-back. Each new test failed
on that unintended success, not on setup or a compiler error. Both isolated
sources were restored byte for byte.

A Kani harness checks arbitrary bytes at lengths zero through four for the
three DEK targets. At unwind bound 5 it proves that a staged header reaches
the authenticated reader only with its target's owner byte, the supported
format and a body byte. All 205 checks passed, with eight unreachable checks;
all four generated cover properties were satisfied. The cover expressions
evaluate their Boolean operands without short-circuiting, avoiding duplicated
unreachable copies. Removing the owner check failed exactly the owner
assertion. This proves the header gate, not AEAD authentication or recovery.
The standard Kani PR runner also proved all 67 selected harnesses and reached
all 49 source covers through its existing floor and vacuity checks.
The roster now counts 99 harnesses and 78 source covers; the full roster was
not solved in this slice, and its previously measured timings are unchanged.

The same raw default-host condition scope passed 3106 unique tests plus the
child-process repeat, with five ignored cases. A new empty build directory
recorded 38419/39598 lines (97.02%) and 6830/7975 outcomes (85.64%): eight more
lines and eleven more outcomes. OATH increased from 433/488 to 436/488 outcomes
(89.34%), and OpenPGP PIN from 165/202 to 173/202 (85.64%). The 27 SDK mapping
warnings and unsupported MC/DC remain unresolved. Reports, source identity,
controls and proof logs are in `target/coverage-pins-20261004/`. This slice
changes no firmware behavior, exclusions, coverage floors or dependencies.
Fuzz coverage is unchanged.

## PIV reference persistence and state proof covers

Four cases cover VERIFY, CHANGE PIN, CHANGE PUK and PUK-based RESET RETRY.
A read-back of zero through three bytes cannot confirm the last charged
attempt, even when the unread buffer byte would equal the expected zero.
Refusals preserve both verifiers and keep that attempt spent; the next attempt
is blocked. Restoring a healthy fixture's budget allows the same command to
complete. A refused reset after a correct comparison also reports a memory
failure, retains the charged attempt and cannot change either verifier.

Refused verifier writes preserve the old references and their usability.
Malformed stored lengths cause no write or retry charge. An empty PIN record
at VERIFY is an absent reference and preserves standing status; other record
faults at VERIFY drop PIN status and freshness. CHANGE and RESET RETRY retain
standing PIN status on these failures, while management authentication remains
in force on all four paths.

One compiled control accepts a zero-byte retry read-back as complete. It passed
the previous default PIV suite's 245 tests, with one ignored, and the new
last-attempt test failed on the unintended `9000` response. Ignoring a refused
retry reset failed both the new test and four existing migration/read-fault
tests; it is additional path coverage, not a newly discovered oracle gap.
Both production sources in the isolated clone were restored byte for byte.

The bounded FIDO two-field-map proof previously generated four properties
for three source covers, with one redundant unreachable copy. Moving the
covers ahead of the assertion branches and evaluating pure Boolean operands
without short-circuiting reached all three generated properties. Its input
alphabet, unwind bound and refusal assertions are unchanged. Removing the
mandatory first-key guard still fails its exact missing-parameter assertion
with all three covers reached. The standard Kani state runner proved all
32 selected harnesses and reached 39 source covers. Its existing allowance
of one dead generated copy remains unchanged; this is not a run of all
99 harnesses or the weekly shards.

The same raw default-host condition scope passed 3110 unique tests plus one
child-process repeat, with five ignored cases. A fresh build recorded
38420/39598 lines (97.03%) and 6831/7975 outcomes (85.66%): one additional
line and condition outcome. PIV's applet root increased from 297/347 to
298/347 outcomes (85.88%). Function coverage remains 3244/3272 (99.14%).
The 27 SDK mapping warnings, unsupported MC/DC and uncounted `match`/`?`
outcomes remain open. Reports, source identity, controls and proof logs are in
`target/coverage-piv-state-20261005/`. Firmware behavior, exclusions, coverage
floors and dependencies are unchanged. Fuzz coverage is unchanged.

## PIV private operations and handshake decisions

Twelve cases exercise GENERAL AUTHENTICATE through the applet's APDU path.
Signing and agreement cover NEVER, ONCE, ALWAYS, a legacy DEFAULT and an
undefined stored PIN policy, before VERIFY, after VERIFY and after a key
operation. Authorization is checked before touch; denied operations return no
private output, preserve the standing management status and cannot acquire PIN
freshness. All four presence results are checked under NEVER, ALWAYS, CACHED,
legacy DEFAULT and undefined touch policies. Only NEVER bypasses the prompt;
every non-confirmation at another policy preserves freshness for a later touch.

A sealed curve inconsistent with the metadata head is refused after touch but
before the PIN spend. Restoring the head makes the same key usable without
another VERIFY. An Ed25519 agreement request is refused before touch; the next
signature verifies independently. Short response buffers at P-256, P-384,
Ed25519 and X25519 operations return a length error after consuming freshness,
and an immediate retry is PIN-gated. Malformed dynamic templates consume neither
touch nor freshness.

Handshake cases reject management answers at private slots, a single-auth
answer to a mutual witness and non-block-sized answers. A mutual witness cannot
be replayed as a single-auth answer using only the encrypted bytes supplied by
the card. Incorrect-length answers consume their challenge without authenticating;
a missing or empty host challenge leaves the mutual witness usable. A correct
witness with a nonempty, incorrect-length host challenge authenticates the host
but refuses its requested cryptogram: the existing command ordering, checked by
the following protected write and read-back. No firmware behavior changed.

Three compiled controls survived all 249 prior default PIV tests, with one
ignored, and failed the expanded suite. Removing the sealed-curve binding and
allowing mutual witnesses at the single-auth verifier both failed on an
unintended `9000`; refunding freshness after a short response failed its spent-PIN
assertion. All three controls were compiled in an isolated clone and the
production source was restored byte for byte.

A fresh raw default-host condition build passed 3122 unique tests plus one
child-process repeat, with five ignored cases. It recorded 38429/39598 lines
(97.05%), 6842/7975 outcomes (85.79%) and unchanged 3244/3272 function coverage
(99.14%). GENERAL AUTHENTICATE reached 299/304 lines and 86/90 outcomes (95.56%),
up from 290/304 and 75/90. Its remaining coordinate diagnostics concern the
key-reference guard at PIN spend and the two challenge-algorithm bindings.
Coordinate aggregation does not replace the four raw missing outcomes. The
normal session writers preserve `pin_fresh` implying `has_pin`; independently
toggling `has_pin` while freshness stays true would require a fabricated state,
not a public command history. These constraints are not exclusions or a new
bounded proof of all histories, including faulted storage.

Reports, source hashes and controls are in `target/coverage-piv-auth-20261005/`.
The 27 SDK mapping warnings, unsupported MC/DC and uncounted `match`/`?`
outcomes remain open. No production source, dependency, exclusion, coverage floor
or proof roster changed. Fuzz coverage is unchanged; no new Kani solve is
claimed for this slice.

## OTP command decisions

Ten cases exercise OTP through the applet's APDU path. Each reserved config
byte is independently refused with a valid CRC at all four slots; refusal
preserves the records, write generation and program sequence. Extended status
checks complete TLV bodies for plain Yubico OTP, HMAC/Yubico challenge-response,
six/eight-digit HOTP and short/static tickets. Only plain Yubico OTP carries
the fixed public-id field.

Both challenge modes cover all four presence answers with and without touch.
Non-confirmation returns no response, writes nothing and advances neither
counter; subsequent confirmation works. HMAC is checked against its digest,
and Yubico responses are independently decrypted to the host challenge and
serial. Short Yubico challenges and both slot-two command offsets are refused.
SELECT checks a lone second classic slot and the extended pair's deliberate
absence from the classic status sequence.

SWAP tests both offset bounds, all valid pairs including self-swaps, and the
first refused write with both source records occupied. A healthy retry moves
both records. Either delete arm accepts an erase that completed despite an
unrelated metadata-read failure, checking the resulting slot contents. These
tests preserve the existing non-atomic SWAP contract. DEFAULT-only cases cover
an omitted scan-map code at each protected slot and an empty legacy device
configuration over an existing record; strict-config compiles those writes out.

Four compiled controls passed all 113 prior default OTP tests and failed the
expanded suite. Ignoring the second CONFIGURE RFU byte returned an unintended
`9000`; removing the HOTP status filter disclosed an extra public-id TLV;
ignoring slot two at SELECT reset the sequence to zero. Removing SWAP's first
offset bound reached an out-of-bounds session-counter swap. All controls ran in
an isolated clone, and its production source was restored byte for byte.

A fresh raw default-host condition build passed 3132 unique tests plus one
child-process repeat, with five ignored cases. It recorded 38430/39598 lines
(97.05%), 6856/7975 outcomes (85.97%) and unchanged 3244/3272 function coverage
(99.14%). OTP's root increased from 219/270 to 233/270 outcomes (86.30%),
and from 589/616 to 590/616 lines. Its 37 raw missing outcomes remain visible.
Coordinate diagnostics include checked APDU-length/slot-array bounds and mode
implications, but also the use-counter ceiling, fused-key read failure between
operations and boot-migration refusals. They are not all unreachable, and
coordinate aggregation does not replace LLVM's raw totals or a bounded proof.

Reports, source hashes and controls are in `target/coverage-otp-decisions-20261005/`.
The 27 SDK mapping warnings, unsupported MC/DC and uncounted `match`/`?`
outcomes remain open. No production source, dependency, exclusion, coverage floor
or proof roster changed. Fuzz coverage is unchanged; no new Kani solve is
claimed for this slice.

## OTP recovery and counter boundaries

Ten cases extend OTP through actual button presses, APDUs and fresh `Fs`
instances over the same medium. A record at `0x7FFE` advances once to `0x7FFF`.
Both a session wrap and a fresh boot leave the saturated counter unchanged
without a write. Older above-ceiling records also stay unchanged. Two refused final
advances across separate boots preserve the stored record and leave the RAM
advance owed; a healthy retry persists it before releasing a ticket.

These tests pin the existing saturation contract. They do not establish ticket
uniqueness past the ceiling: the `(use, session)` position can repeat there.
The [OTP guide](../../docs/guides/otp.md#yubico-otp-validation) now states that limit and
the need to reprogram with new verifier secrets before reaching it.

CONFIGURE, UPDATE and a first press refuse a fused key lost between the slot
probe and the write; the stored bytes, sequence and counters stay unchanged.
The reader deliberately supplies plausible key bytes even when it returns
failure. Restoring it makes the command work. SWAP refuses an unread latched
key before moving either occupied record, and both writes share one successful
read even if the later status probes fail. Challenge responses verify the
keys after the move; the existing non-atomic SWAP contract remains.

Two refused migration writes preserve plaintext or pre-OTP records through
fresh boots, with and without a fused key. Recovery preserves the full counter
tail, opens the current seal, stays idempotent and produces the next position.
Repeated read faults at each migration probe preserve the old medium and the
scrub marker until a healthy pass. Six inconsistent lengths are refused when
calling the public `Apdu` API directly; that scope is distinct from parsed wire
inputs, whose parser already enforces the advertised length.

Three compiled controls passed all 123 prior default OTP tests and failed the
expanded suite. Acknowledging a failed fused-key write returned an unintended
`9000` and released a ticket; acknowledging truncated CONFIGURE data returned
`9000` instead of `6700`. Re-reading the fused key inside SWAP's writes wrongly
refused a move that had already obtained its device context. Its failing
assertion expects success and measures that coherence contract, not an
authorization refusal. Production source in the isolated clone was restored.

A fresh raw default-host build passed 3142 unique tests plus one child-process
repeat, with five ignored cases: 38444/39598 lines (97.09%), 6870/7975 condition
outcomes (86.14%) and unchanged 3244/3272 functions (99.14%). OTP's root reached
246/270 outcomes (91.11%) and 603/616 lines. Its 24 raw missing outcomes remain
visible; coordinate diagnostics do not replace them. The two existing counter
Kani harnesses verified and reached all four source covers. They assume a
stored counter within the ceiling and prove arithmetic, not whole faulted
histories or uniqueness at saturation.

Reports, source hashes and controls are in `target/coverage-otp-recovery-20261005/`.
The 27 SDK mapping warnings, unsupported MC/DC and uncounted `match`/`?`
outcomes remain open. No production source, dependency, exclusion, coverage
floor or proof roster changed. All ten cases run in both default and
strict-config. Fuzz coverage is unchanged.

## OTP HID transmission and plaintext record bounds

Five cases extend the transport and record tests. `FrameTx` responses of every
length from zero through 72 bytes check the capped payload, CRC residual,
sequence tags, zero padding and exactly one end marker. `active()` stays true
after the last data report until that marker is emitted. Replacing a response
at every report boundary, including before its marker and after draining it,
starts the replacement at sequence zero without carrying old bytes forward.

Plaintext reads preserve every accepted length from 52 through 60 bytes and
clear the previous record's unused tail. Each other length through 88 bytes,
plus 89 and 176, is refused without writing or truncating the medium. A healthy
read then succeeds on the same scratch. Two persistent read faults preserve
the error, clear the old secret and leave the medium unchanged; restoring the
reader allows recovery.

Four compiled controls passed all 133 prior default OTP tests and failed the
expanded suite. Dropping the pending-marker state made `active()` false too
early. Retaining the old sequence started a replacement at `0x41` instead of
`0x40`. Accepting a short plaintext record returned `Some(0)` instead of
absence, and removing the scratch wipe left the previous `0xD3` bytes behind.
These are assertion failures in compiled tests; production source in the
isolated clone was restored.

The remaining checked-copy guards need reachability evidence. A capped TX body
has at most 66 bytes including CRC in its 72-byte buffer; while sending data,
`offset + copied` cannot exceed that total. An accepted plaintext length is at
most 60 in buffers of 60 and 88 bytes. RX accepts only sequence 0 through 9 in
ten complete seven-byte chunks. These arithmetic observations do not constitute
a new Kani solve or erase the raw uncovered outcomes.

A fresh raw default-host build passed 3147 unique tests plus one child-process
repeat, with five ignored cases: 38445/39598 lines (97.09%), 6873/7975 condition
outcomes (86.18%) and unchanged 3244/3272 functions (99.14%). HID reached 34/38
outcomes and the record codec 19/20, gaining three outcomes and one line.
Four raw missing HID outcomes and one record outcome remain visible. Reports,
source hashes and controls are in `target/coverage-otp-hid-record-20261005/`.
All five cases run in default and strict-config. The 27 SDK mapping warnings,
unsupported MC/DC and uncounted `match`/`?` outcomes remain open. No production
source, dependency, exclusion, coverage floor or proof roster changed. Fuzz
coverage is unchanged.

## OTP HID fuzz oracle and copy proofs

`otp_hid` and its Miri mirror now call one shared oracle. RX still consumes
eight-byte reports and refuses to release payload bytes on reset, bad CRC or
an incomplete frame. A second interpretation reads independent response
histories: body length, poll count and body bytes. TX therefore runs without
waiting for a valid RX CRC. Loading another body replaces any pending stream.

Assertions check the capped body, CRC suffix against a separate bitwise
reference, sequence flags, zero padding, one end marker and unchanged output
after exhaustion. Empty input also runs TX, so the existing empty-input gate
row checks these assertions. Four sibling tests exercise every body length
through 73 and every poll boundary, truncated histories, a valid RX frame and
its corrupt counterpart. The Miri roster now contains 55 unique tests in both
default and flavours; listing a roster alone is not execution evidence.

All five OTP oracle tests, including the existing seed replay, passed on the
host in both configurations. The same five passed under Miri's strict
provenance policy with seeds 0 through 7 on the final source. The exhaustive
replacement test runs inside that interpreter, not only as a native fixture.

Three new Kani harnesses run in the existing `pr` and `light3` tiers. The full
`pr` runner verified 70 harnesses and reached 58 source covers. The new nine
covers are reachable without raising the dead-cover allowance. TX uses real
load/next calls and symbolic bodies through 72 bytes; replacing at each data
or marker boundary preserves copy bounds, sequence and exhaustion. RX proves
one arbitrary report from a fresh receiver, including its checked chunk index
and release/reset behavior. Both stub CRC arithmetic; they prove transport
behavior under that abstraction, rather than the CRC function or RX histories.

The plaintext proof uses the real reader and `Fs`, a modeled successful
backend and arbitrary bytes and stored lengths through `MAX_VALUE_BYTES`.
Accepted lengths preserve exactly the returned bytes, rejected lengths clear
the old record, and no read writes the medium. Its valid-slot predicate maps
one slot to FID 7 inside `Fs`'s 24-FID Kani cache. This proof excludes slot
authorization, backend faults and other FIDs; host tests retain those cases.

Three compiled fuzz controls passed the old target and failed the shared
oracle. Losing the pending marker also failed the actual `check.sh` fuzz row,
with its full 52-target build and external replay; other gate rows were skipped
in that isolated experiment. Retaining the old sequence emitted `0x41` instead
of `0x40`, and returning zero from CRC emitted `FF FF` instead of `00 00` for
an empty response. The latter two controls replay fixed inputs through the
compiled libFuzzer target. Two Kani controls failed through `kani.sh` on the
pending-marker assertion and the required refusal of a short record. Failure
locations were inspected; neither was a timeout or a compilation failure.

Fresh default `otp_hid` coverage replayed the same 460 frozen inputs before
and after, including four declared fixtures, with raw profiles cleared for
each stage. HID moved from 89/224 to 92/224 lines and 131/296 to 135/296
regions. This is one target's footprint, not aggregate fuzz coverage. Reports,
source snapshots, binary hashes and controls are in
`target/coverage-otp-hid-assurance-20261005/`. No firmware behavior, dependency
or coverage exclusion changed. The previous default unit result remains the
last measurement: 97.09% lines and 86.18% condition outcomes. It was not
re-measured here; the last aggregate fuzz result remains 63.20%.

## Independent FIDO token authorization conditions

Two wire-level tests exercise makeCredential and getAssertion through
`process_cbor` under PIN protocols 1 and 2. Each ceremony has eleven cases:
valid bound and unbound tokens; bad MAC, missing command permission, missing
UV and inactive tokens in both binding states; and a token bound to another RP.
An unbound token's stale RP hash does not authorize or refuse the request;
successful use binds it to the requested RP. The other conditions remain
permissive while the condition under test changes.

Every refusal must return PIN_AUTH_INVALID with only the status byte, leave
the output tail untouched, request no presence, preserve all stored records
and the store's mutation generation, and leave the token's bytes, flags,
binding and timers unchanged. Repairing only the rejected condition allows
the same token to retry. Successful use asserts UP and UV, refreshes only the
usage timer, binds the RP and consumes permissions down to largeBlobWrite.

Eight compiled controls passed the previous 947 unique default FIDO unit
tests and failed the expanded suite. Removing the permission or RP check in
either command, or UV enforcement in makeCredential, incorrectly returned
success instead of PIN_AUTH_INVALID. Refreshing either command's token before
a refusal changed its usage timer. Binding getAssertion's unbound token before
a refusal changed its RP state. The failing assertions were inspected in
each case; compilation failures and timeouts are not counted as kills.
An isolated clone and separate build directory retain binary hashes before
and after adding the tests. Production source was restored in that clone.
On the final `*_tests.rs` source, removing getAssertion's permission check
also failed the actual `check.sh` host-test row in that clone: success was
returned instead of PIN_AUTH_INVALID. Other rows were skipped for this
isolated control; the normal full gate runs separately.

The five Boolean conditions in each authorization guard now have both
outcomes in the raw per-instantiation counters: the coordinate subtotal moved
from 15/20 to 20/20 across the two guards. This selected subtotal is distinct
from LLVM's file summaries, which remain 178/212 outcomes for makeCredential
and 209/238 for getAssertion. It does not replace those summaries or establish
whole-core MC/DC. The test cases pair the authorization inputs independently;
native MC/DC instrumentation remains unsupported.

A small generic probe reproduces the distinction. Splitting the three
`a && b` input pairs between two instantiations reaches all four coordinate
outcomes, while LLVM's file summary reports 3/4. Running all three pairs in
one instantiation makes that summary 4/4. Both stages use the same compiler,
condition instrumentation and source function, with profiles cleared between
runs. A merged coordinate subtotal therefore cannot silently replace the
standard denominator.

A full default-host condition run passed 3149 unique unit tests plus one
child-process repeat, with five ignored cases. The raw workspace result is
38445/39598 lines (97.09%), 6873/7975 condition outcomes (86.18%) and
3244/3272 functions (99.14%), unchanged from the previous measurement.
The existing report selection omits the new `*_tests.rs` file and retains
verification helpers. The new guard observations do not increase those
aggregate source summaries.
The 27 SDK HTML mapping warnings and uncounted language constructs remain.
Both new tests also passed under strict-config. Raw exports, source snapshots,
reproduction commands and controls are in
`target/coverage-fido-token-20261005/`. Firmware behavior, dependencies,
coverage exclusions and floors are unchanged. Fuzz coverage was not re-measured.

## 2026-10-05 Assertion failure and retry boundaries

Eleven wire-level tests now exercise every truncated prefix of a resident
record, an inconsistent RP-hash prefix, all insufficient output capacities
for getAssertion and getNextAssertion with and without UV, repair of a corrupt
next box, channel refusal near expiry, transient/persistent seed and counter
read failures, and a cut before the next counter write. They check returned
status, published reply length, untouched buffer canaries, persistent records,
counter position and the idle timer. Successful retries verify the signature
against the public key registered earlier and check the expected user and
per-credential signCount. A failed Begin must disarm its walk; a retriable
failed Next must preserve its leg and timer.
They also cover oversized allowList IDs, all UV/allowList combinations for
credProtect=2, and silent discovery through every Next leg without UP or UV.

Seven compiled controls survived the previous default FIDO suite and fail
these tests: persisting either command's counter before encoding its reply,
refreshing the Next timer before refusal, keeping a walk after a failed Begin,
ignoring the stored RP prefix during discovery or allowList lookup, and
ignoring a refused Next counter write. The assertions show the protected
effect or wrong status, rather than counting a compile failure as a kill.
The premature Next counter control also fails the actual `check.sh` host-test
row in the isolated clone; other rows are skipped only for that control.

The existing `fido_session` target also varies assertion output capacities and
checks counter/Next-position preservation on refusal. Seven locally encoded
seeds register another resident credential with a valid token, discover both
accounts, and mix short and complete Next replies with retries. They pass under
default and `flavours`. Two compiled controls pass with the corresponding new oracle
removed and fail through `cargo fuzz run` with it present: a premature counter
write changes stored bytes, and premature timer refresh changes the leg's
timestamp. Restoring the source reproduces the passing binary hash.

| Fuzz control | Oracle removed | Oracle present | Observed defect |
|---|---|---|---|
| Counter persisted before Next output | Exit 0 | Exit 1 | Stored count changes from 1 to 2 on a refused reply |
| Timer refreshed before Next error | Exit 0 | Exit 1 | Timestamp changes from 999 to 1996 on a refused reply |

The fresh raw default-host run passes 3160 unique unit tests plus one
child-process repeat, with five ignored cases. It covers 38446/39598 lines
(97.09%), 6879/7975 condition outcomes (86.26%) and 3244/3272 functions
(99.14%). This adds one line, six condition outcomes and fifteen regions.
The production getAssertion file's standard summary moves from 209/238 to
215/238 condition outcomes. Function totals remain unchanged.
MC/DC, the 27 SDK HTML mapping warnings and the
uncounted language constructs remain open. The full 52-target fuzz union
was not re-measured. Reproduction commands, raw exports, control logs and
seed provenance are in `target/coverage-assertion-failures-20261005/`.
Firmware behavior, dependencies, coverage selection and floors are unchanged.

## 2026-10-06 Profiles, shared fuzz replay and delivered images

The fresh default macOS arm64 condition run passed 3163 unique unit tests,
one child-process repeat and five ignored cases. Its raw result is
38449/39598 lines (97.10%), 6879/7975 condition outcomes (86.26%) and
3245/3272 functions (99.17%). The added display case exercises shared
borrows and PIN state through a cloned `Parked` value. Two retired-slot PIV
cut sweeps cover EC generation and RSA persistence: another slot stays byte
identical, a committed key receives its generated policy, and a key left
without a metadata head cannot authenticate. Ignoring a failed head write
compiles and fails the success oracle in both sweeps; restoring it passes.
These are command-level record cuts, not a replacement for byte-level NOR
cuts or interrupted recovery. PIV keygen's raw line and condition summaries
did not increase. `metrics-after-retired-cuts/` and `retired-cut-controls/`
under `target/testing-completion-20261005/` retain the reports and controls.

The same host-testable workspace also passed with both dev and test
`opt-level=0` under pinned stable Rust: 3163 unique unit tests, one child-process
repeat, five ignored cases and nineteen passing doctests. It took 380 seconds;
`host-unoptimized/` retains the command, compiler, source hashes and output.
This is separate from the failed unoptimized device image described below.

Seventeen separate profiles passed on ARM Linux with the pinned nightly
compiler. They retain JSON, HTML, feature closure, source hashes, exits and
elapsed costs in `linux-profiles/`. These measurements precede the three tests
above; their source snapshots identify that boundary. Their maps are kept
separate, including profiles that change the denominator:

| Firmware features | Raw lines | Condition outcomes |
|---|---|---|
| advertise-pqc | 38448/39598 | 6878/7975 |
| fips-profile | 38383/39598 | 6858/7975 |
| fips-profile,advertise-pqc | 38385/39598 | 6858/7975 |
| strong-pin | 38443/39598 | 6871/7973 |
| strong-pin,advertise-pqc | 38445/39598 | 6871/7973 |
| always-uv | 38446/39598 | 6879/7975 |
| always-uv,advertise-pqc | 38448/39598 | 6879/7975 |
| strict-up | 38440/39598 | 6865/7968 |
| strict-up,advertise-pqc | 38442/39598 | 6865/7968 |
| display | 38453/39609 | 6883/7979 |
| strict-config | 38321/39475 | 6833/7929 |
| largeblob-ext | 38476/39641 | 6867/7976 |
| preview-sign | 39001/40185 | 6948/8055 |
| preview-sign,largeblob-ext | 39035/40228 | 6938/8056 |
| display,strong-pin | 38450/39609 | 6875/7977 |
| display,fips-profile | 38390/39609 | 6862/7979 |
| fido-conformance | 38440/39598 | 6865/7968 |

All seventeen original HTML exports retain six SDK mapping warnings. LLVM's
dump names `Apdu::is_secure_messaging` at hash zero. A separate isolated ARM
Linux full-workspace `fido-conformance` pair removes all six by withholding
`inline` on that fifth SDK method under `cfg(coverage)`. Every raw total and SDK
file summary stays identical. The pair includes the three new PIV/display cases
and records 38443/39598 lines and 6865/7968 outcomes in both builds. Its JSON,
HTML, compiler, commands and source hashes remain in `linux-sdk-mapping-pair/`.
The older seventeen reports are retained with their warnings.
These ARM results also do not establish the x86_64 GitHub lane or whole-core
MC/DC, which the pinned rustc still cannot instrument.

Fresh 52-target corpus replays cover 20569/32552 repository lines (63.19%) in
default and 20216/32806 (61.62%) in `flavours`; vendored sources remain in
both denominators. The maps are incompatible and are not combined. Seven
encoded assertion/retry histories are retained in the existing corpus path.
Miri now imports the actual `fido_session` target body; both configurations
passed its eight declared seeds. The ordinary native replay passed all 52
targets. `fuzz-default/`, `fuzz-flavours/` and `shared-session-miri*.log`
retain these independent results.

Separate host-tool measurements precede the later image fixes. TUI has
1637/3424 lines and 192/302 condition outcomes. The emulator report has
3882/6878 lines and 690/1216 outcomes, including five covered lines of eight
from a standard-library TLS helper. The Python CLI has 3640/4618 statements
and 560/1012 branch outcomes. The ordinary runner tests have 13007/28171
statements and 2001/6988 outcomes with `scripts` as their source scope;
the 2700 assurance cases were not part of that coverage run. None of these
denominators belongs in the firmware-core percentage. Raw reports and source
hashes are bound by `host-tools-manifest.json`.

The ordinary optimized, partitioned 4 MiB image passed the complete laboratory:
native comparison, ML-DSA-87, 81 native/89 image operation entries, RSA-2048,
3072 and 4096 generation with core1, stack/residue controls and nineteen power
cuts. A separately built local v0.4.11 tag upgraded with its OATH key, resident
FIDO signing key and changed OpenPGP PIN intact. PICOBOOT and MSC passed the
full ARM Linux USB/IP runner after a bounded detach retry fixed a reboot race.
These runs are retained in `image-release/`, `release-upgrade/` and
`usbip-linux-arm-retry/`; their manifests identify the tested binaries.
The full USB/IP runner passed again with the capacity and panic fixes in
`usbip-linux-panic-final/`: nine suites, PICOBOOT reload/reboot and OTP checks,
and MSC UF2 reload with OATH persistence. The physical key was not involved.

Larger images exposed a fixed 4 MiB assumption in the flash model. Capacity now
follows the ELF through identity, upper-address reads, erase and persistence;
ordinary 4 and 8 MiB images pass the native comparison and residue controls.
The unoptimized 4 MiB build exceeds the code partition. An 8 MiB build links,
but its storage constructor drives SP below SRAM and then panics before USB.
It remains a failed image scenario. The diagnostic instruction trace is in
`unoptimized-instruction-trace.txt`; it does not prove silicon stack-fault
behavior. The laboratory now detects a sampled PC anywhere inside either
core's panic handler and resolves the caller before the return address enters
the next symbol. Removing either fix fails the actual `check.sh` emulator
test row; restoration passes all 206 tests. macOS and ARM Linux tests and
Clippy pass. Hardware state, official FIDO results and firmware behavior were
not changed by these emulator and test-only commits.

## 2026-10-06 Seed replacement and interrupted certificate recovery

Two vendor-command tests sweep every record mutation during seed import and
then every mutation during the next boot's certificate repair. After remount,
the seed is exactly old or new. A new seed has a new credential-store state;
any surviving certificate has the matching public key and verifies under an
independent RustCrypto signing key. Healthy recovery preserves the chosen seed,
restores a missing certificate and becomes write-free on its next invocation.
The sealed export window, global sign counter, largeBlob and LED record survive.
These are record-level cuts; byte-level NOR cuts remain a separate scope.

Removing the old-certificate deletion fails the new pre-recovery cut oracle,
while all pre-existing default FIDO cases pass. Removing the credential-store
state renewal fails both new tests and existing cases. Both controls compile
and fail the actual `check.sh` host-test row in an isolated copy; restoration
passes. The default FIDO suite and selected FIPS, always-UV, conformance,
strong-PIN and strict-config recovery cases pass. Raw command and control logs
are retained under `target/testing-completion-20261005/`.

A fresh default-host condition run passes 3165 unique unit tests plus the
child-process repeat, with five ignored cases. Its line, function and condition
totals are unchanged: 38449/39598, 3245/3272 and 6879/7975. Both the semantic
improvement and the unchanged raw percentage matter. `metrics-after-backup-recovery/`
retains source selection, commands, JSON, LCOV and HTML. Its export has no SDK
mapping warnings; unsupported MC/DC and uncounted language constructs remain.
The new test file was still untracked during this measurement and was absent
from its saved diff; its later local commit `461de8dd` retains the source.

The metrics runner now saves staged changes in the diff from `HEAD`, hashes
the declared build inputs, saves untracked inputs, and records its Rust flags.
Different input hashes at the end leave the report incomplete. Eight runner
cases pass. Removing staged-diff capture, untracked-file retention or the final
hash comparison fails the corresponding case through `check.sh`'s existing
pytest row selected with `-k metrics`; restoring the source passes. These
controls remain in `metrics-provenance-row-controls.json`. Older reports are
kept with their original provenance limitations.

## 2026-10-06 Registry reset and source snapshots

Two SDK command-path cases cover an enabled applet above mask bit 31 and a
selected applet removed before card reset. Reset clears selection, command
chaining and the entire held response even when the old slot no longer exists.
The next GET RESPONSE cannot replay its tail. Disabling the higher slot or
returning before reset cleanup fails the corresponding case through the existing
host-test row selected to these cases; restoration passes all 76 SDK tests.

The latest default-host report passes 3167 unique unit tests plus the child
repeat, with five ignored cases. It records 38449/39598 lines (97.10%),
6880/7975 condition outcomes (86.27%) and 3245/3272 functions (99.17%).
`metrics-after-sdk-registry/` retains the compiler, commands, raw exports,
Rust flags and hashes of 563 build inputs. Its untracked SDK test file was
saved byte for byte under `untracked/` and later committed as `58984cae`.
The start/end input hashes agree and HTML has no SDK mapping warnings.
These results do not establish MC/DC or cover the uncounted language constructs.

## 2026-10-06 Backup on the delivered image

The full optimized, partitioned-image laboratory passes with fifteen new
backup operation rows: export, seed replacement, restored identity, certificate
binding and signatures, stale-credential refusal, invalid AEAD-tag refusal,
finalization and sealed state after reboot. The whole matrix has 96 native and
105 image entries, including diagnostic controls. Backup's maximum observed
core0 stack use is 33536 bytes; core1 uses at most 520 bytes in these rows.
The known old/new seed and spent MSE key have zero matches in the four declared
prefix/suffix scans; planting the seed in SRAM makes the residue check fail.
These searches do not prove absence of every possible secret representation.

The existing image CI command selected to native operations fails with a
valid certificate over the superseded seed. Removing the backup matrix hook
makes that same control pass; restoring all source bytes passes again. The
ordinary full laboratory then passes on both backends, including ML-DSA-87,
RSA-2048/3072/4096 generation in both applets and nineteen power cuts.
`image-backup-final/` retains binary hashes and reports; the selected wiring
controls are in `backup-image-native-row-controls.json`. No GitHub job or
physical-key operation is implied by these local commands.

## 2026-10-06 Byte-level seed recovery and PIV attestation

The existing `power_cut` target now drives LOAD over the real `SeqStorage`
with a latched, byte-granular NOR fault. Input bytes select preceding store
churn, the LOAD cut, a second cut during certificate repair and the replacement
seed. Fresh caches after each cut must observe exactly the old or new seed,
a matching surviving certificate, a renewed credential-store tag with the new
seed and unchanged backup seal, sign counter and largeBlob. Healthy repair
preserves that seed and becomes write-free on its next invocation.

A deterministic run covers 3505 histories: LOAD positions zero through 700
at three initial churn states, then recovery positions zero through 700 at two
interrupted LOAD positions. Its checks reach torn LOAD, torn repair, replaced
seed and completed LOAD. Forty-five retained inputs replay through the existing
`check.sh` fuzz row. Omitting certificate deletion or tag renewal fails the
corresponding semantic assertion; omitting the new corpus inputs hides the
certificate defect. Restored sources pass all 52 targets and the corpus row.
The imported target body also passes Miri's eight execution seeds in both
default and `flavours`; neither result is a physical flash experiment.
The earlier separate Miri storage mirror was removed in `80e07f21`.

Three PIV APDU tests cover missing F9/slot keys, incomplete and unsupported
metadata, torn RSA/EC/Curve25519 records and short certificate output. Refusals
return no certificate, write nothing and preserve standing PIN freshness and
management authentication. Restoring healthy records permits attestation again.
A control returning `9000` after a refused response append passes all 263
previous PIV tests, with one ignored, but fails the new short-output case through
the selected host-test row. Restoring the source passes. The new cases also
pass under the FIPS profile. `backup-byte-*` and `piv-attestation-*` logs and
control manifests remain under `target/testing-completion-20261005/`.

A separate native/image backup repeat now signs with the same resident key
created before a refused LOAD. The independent signature verifies and its image
row has no known seed matches, with 14400 bytes of observed core0 stack use.
That selected matrix has sixteen native rows and seventeen image entries,
including its planted-leak control. It is retained in `backup-image-refusal/`;
the earlier full image matrix retains its original counts.

Reviewing the latest default report's 27 unexecuted function coordinates finds
24 verification helpers, two compile-time UI initializers and one host thread-local
storage helper. The selected file list and summed instantiations are retained in
`raw-function-residual-classification.json`. The UI helpers run in constant
assertions and the constant breathe palette; the ML-DSA probe belongs to an
ignored stack test. Raw function coverage remains 3245/3272. This classification
does not resolve the unexecuted production lines or condition outcomes, and
other profiles still require their own residual review.

## 2026-10-06 Refused commands, OATH read faults and crypto buffers

New FIDO command cases independently vary UV and credProtect when judging
resident and nonresident exclude-list entries. A supported algorithm under an
unknown credential type cannot register. U2F cases cover malformed request
widths and every short VERSION, REGISTER and AUTHENTICATE output; refusals emit
no partial certificate, handle or signature, and authentication still spends
its committed counter. PIV reset varies the two blocked retry references
independently. MOVE and GENERATE cases preserve unrelated records, source keys
and orphaned destination policy when persistence refuses the command.

The OATH fault sweep found a production defect: a transient read failure in
CALCULATE ALL's only-increasing preflight was collapsed into an absent record.
The subsequent response pass could read it successfully and return an OTP
without persisting its challenge mark. The preflight now retains storage
errors and refuses with `6581` before installing a response chain. The persisted
format is unchanged, and the firmware build counter advances to `0x0A8D`.
Existing callers of the optional seal reader keep their previous behavior.

Two command-path tests cover transient faults and a persistent fault at each
of three credential positions. They check exact status and empty body, no
SEND REMAINING tail, unchanged unread suffix and recovery. The committed prefix
must refuse CALCULATE at its attempted challenge; ciphertext inequality alone
would not establish that fact because a new nonce changes the seal. A control
that re-seals without advancing the first challenge fails this new semantic
assertion through the actual host-test row. The restored source passes.

The shared OATH fuzz flow varies algorithms, digits, full/truncated output,
credential counts, failed positions and transient/latched faults. Its prefix
refuses the marked challenge, its unread suffix accepts that challenge after
fault clearance, and a healthy bulk retry returns independently computed HMAC
results. Forty-eight retained histories reach this flow through `oath_apdu`.
The actual libFuzzer runner fails on the folded-read defect with a frozen input;
removing the mark oracle makes that same mutated production source pass.
Restoration passes. Separate 30-second default and flavours campaigns pass;
these are OATH campaigns, not evidence for the entire target roster.

Seven crypto tests cover short base64url, PIN-protocol ECDH/AES/HMAC and versioned
AEAD outputs. They assert `BadLength`, unchanged full-buffer canaries, valid
exact/extra capacities and unchanged output tails. Truncated IVs and AEAD
envelopes are refused before writing plaintext. Empty `hash_multi` input has an
exact serial-only SHA-256 oracle. Returning `Ok(0)` instead of each of eight
length refusals compiles and fails its selected test through the host-test row;
all restored controls pass.

Three further crypto cases decode both URL alphabet symbols, refuse zero or
out-of-range private scalars and propagate incomplete AES-CBC block errors
with sufficient output. The latter exercise error exits that condition counters
do not count. Six OATH command cases cover unsupported access-code algorithms,
missing RENAME names, malformed GET CREDENTIAL names, a refused individual mark
write, an only-increasing HOTP bulk placeholder and password-safe values at
255/256 bytes through extended APDUs. Removing GET CREDENTIAL's first-tag guard
returns the stored password on the new malformed input and fails the actual
host-test row. The restored source passes. Malformed RENAME and GET CREDENTIAL
retain their existing `6700` status; this slice changes no error policy there.

The current default macOS condition report passes 3201 unit cases plus the
child-process repeat, with five ignored cases. It records 38497/39623 lines
(97.16%), 6910/7975 condition outcomes (86.65%) and 3248/3275 functions (99.18%).
PIN-protocol helpers reach 125/125 lines and 12/12 outcomes. Base64url reaches
74/74 lines and 10/10 outcomes; raw residuals remain visible. The report binds
current tracked and untracked build inputs by hash and has no SDK mapping
warnings. These are instrumented condition outcomes, with the same unsupported
MC/DC and uncounted `match`/`?`/iteration limitations as earlier reports.

The delivered-image error matrix adds invalid token MACs and spent-token
refusals, invalid PIV peers and wrong-PIN status invalidation, and malformed or
off-curve OpenPGP peers. Successful signatures or agreements after recovery
are independently verified. Its retained pre-repair run has 110 native and
119 image entries. The runner also refuses direct/chained APDU error bodies
and partial CTAP error maps. Removing either guard fails the existing pytest
row; healthy payloads and empty refusals pass.

The local controls retain these scopes and failure directions:

| Control | Observed failure | Entry point |
|---|---|---|
| Fold OATH preflight read failure | `9000` plus OTP instead of `6581` and an empty body | Host-test row; libFuzzer frozen-input run |
| Omit the preflight call | A bulk OTP precedes its persistent mark | Host-test row |
| Re-seal without the first mark | Prefix CALCULATE succeeds at its supposedly spent challenge | Host-test row |
| Return success for a short crypto buffer | `Ok(0)` instead of `BadLength` | Host-test row, eight controls |
| Weaken exclude visibility/type checks | Incorrect exclusion or registration status | Host-test row |
| Ignore PIV reset/MOVE checks | A live retry reference resets, or an orphan destination gains a key | Host-test row |
| Report successful short U2F output | Partial-output refusal becomes success | Host-test row |
| Remove APDU/CTAP refusal-body checks | A deliberately leaked error body is accepted | Pytest row |
| Remove GET CREDENTIAL's first-tag guard | A malformed name request returns the stored password | Host-test row |

Reports, source snapshots, raw exports and control logs remain under
`target/sqlite-completion-20261006/`. The pre-repair `coverage-default/` and
eighteen `linux-profiles/` reports retain their original hashes; `coverage-final/`
names the initial repaired source and `coverage-current/` includes the later
command-field oracles. Every lock endpoint moved by citation repair
retains its original text. No toolchain pin, capacity, assertion or coverage
floor was weakened, and no CI job or physical-device operation is implied.

The remaining KDF condition (`iters > 0`) cannot be false after entering its
nonempty-input arm: `iters` starts at 256 and subtracts a positive `len` only
while strictly greater than that value. It therefore stays positive. A valid
nonzero P-256 scalar also produces a finite uncompressed point with both
coordinates; the fixed 65-byte SEC1 encoding has the required prefix and width.
These are source invariants, not new Kani results. Raw KDF coverage remains
172/172 lines and 21/22 outcomes. They do not classify the rest of the core's
1065 unexecuted outcomes or establish MC/DC.

The final 52-target corpus replay passes in both configurations with unchanged
start/end source hashes. Its separate repository-source maps record 20797/32561
lines in default and 20441/32442 in flavours, including vendored sources.
They are retained under `fuzz-coverage-verified/` and are not combined. Earlier
exports interrupted by source changes remain incomplete. The final corpus is
saved in `retained-fuzz-corpus.tar.gz`. The shared OATH flow passes Miri's eight
execution seeds; its ordinary flavours replay also passes. The Miri roster
contains 57 unique cases. Removing the new mark test makes the actual
`miri-all.sh` command fail its 57-case floor before executing a shard;
restoration passes the selected fast framing shard. This does not claim that
every Miri case was executed in this slice.

The complete current optimized, partitioned 4 MiB no-touch image passes the
existing image-suites command: native comparison, ML-DSA-87, stack/residue
positive controls, 110 native/119 image operation entries, RSA-2048/3072/4096
generation in both applets and nineteen power cuts. `image-current/` records
the binary hashes; its emulator identity reports `0x0A8D`. Physical presence,
silicon behavior, the unoptimized-image failure and other build profiles
retain their separate evidence scopes.

The code gate is composed green: the full invocation reached a missing
CHANGELOG build label, the resumed tail exposed three shifted deleter pointers,
and the repaired tail passes all remaining rows, including 918 runner tests.
Formatting, host Clippy/tests and the fuzz replay row were repeated after the
additional tests. One full assurance invocation passes 2700 cases; final
citations and documentation checks pass after the later prose and fixtures.
`local-results.json` retains the component logs and source snapshot. This is
not a single uninterrupted code-gate invocation or an actual GitHub run.

The whole-plan criteria remain open. The next local scope includes classifying
the remaining core outcomes, final-source profile measurements and extending
fault/recovery histories for the remaining persistent commands. OATH's current
byte selector also couples count and failed position: with three credentials,
the fuzz flow generates failures at positions one and two, while position zero
is covered by the independent command test. Decoupling those inputs remains
phase-5 work. Unsupported MC/DC and device-only/actual-CI evidence remain
visible gaps; none of these raw reports is a whole-project 100% claim.

## 2026-10-06 Independent fault positions and recovery exits

OATH's mark-flow selector now keeps fault mode separate from its other settings
and reads the failed credential position from a second byte. A regression first
observed `(3, 1)` where the requested three-credential first fault was `(3, 0)`.
All six valid count/position pairs are now reachable; toggling the latched-fault
bit preserves the pair. The corpus retains 144 three-byte histories, with an
independent position and an enabled semantic-flow marker. Historical two-byte
seeds remain valid inputs. Returning either the coupled position formula or the
unmasked count fails the selected test through the actual `miri-all.sh` command;
restoration passes. Its current roster is 58 cases. Both mark tests pass eight
Miri execution seeds, and the ordinary flavours replay passes.

The new first-position history also detects the original folded-read production
defect through the actual libFuzzer runner: `9000` plus codes replaces the required
`6581` and empty body. Removing the mark oracle makes that same defective source
pass; restored sources pass. Both complete 52-target corpus replays pass with
matching start/end source hashes, retaining separate default and flavours maps.
This closes the selector restriction recorded in the preceding slice, not the
whole stateful-fuzzing phase.

Ten OATH tests extend recovery and stored-state evidence. A partly sent final
LIST entry disappears through another applet instance; SEND REMAINING refuses
and clears the tail. A truncated scan recovers and confirms missing slots
without modifying a healthy neighbor. CHANGE's first PIN write spends a retry,
then an injected fault refuses only its replacement write: both grants close,
the old verifier remains intact and the old PIN works after remount. RESET
receives duplicate FIDs across multiple batches and removes each owned value
exactly once while preserving an unrelated record.

Legacy plaintext access-code migration preserves mutual HMAC authentication and
the protected credential's RFC OTP. Its record-level compound sweep interrupts
migration and recovery, then remounts and repairs again. Healthy repetition is
write-free. Oversized or NAME-only old records remain byte-identical; extended
LIST skips a name whose extra property makes its length unrepresentable, and
GET omits only an oversized password-safe field. The seal primitive rejects
plaintext beyond its ceiling even when the destination is large enough. These
are explicitly legacy/corrupt-record fixtures, not newly accepted PUT inputs.

Seven host-row controls compile and fail their intended semantic assertion:
lost LIST tail, duplicate deletion, skipped access-code migration, resealed
invalid record, omitted plaintext ceiling, wrapped password-safe length and
successful status after a refused final PIN write. All restored variants pass.
The OATH suite passes 200 cases.

The next slice exercises power and host cancellation through public presence
requests with worker borrows held. A continuing Allow gesture cannot approve
after power sleeps and locks the panel; a tap after CANCEL cannot save a
registration. The tests check dark glass, backlight, lock, UP/cancel cleanup,
LED restoration and a healthy later request. Backup confirmation is declined
after the correct PIN: a previously spent retry resets, proving authentication
reached the confirmation, while seal state, seed and export/finalize events
remain unchanged. Secure-PIN tests cover OpenPGP's maximum length and the next
byte with independently sufficient output space and whole-buffer canaries.

The real `SeqStorage` scrub test derives cleanup's final program position from
an identical clean run. A one-shot failure there must report `MemoryFatal`,
preserve the complete counter partition and live records after remount, and
leave a filler that a healthy retry removes. Ignoring that cleanup error fails
the host-test row. Removing either power guard, registration cancellation,
seal-confirm refusal or the PIN ceiling also fails its selected row in the
correct direction. The initial registration script let Allow precede CANCEL;
its baseline failure is retained as fixture diagnostics, not a mutant kill.
The first backup script reached inactivity timeout; the final explicit-Back
fixture completes in about half a second and has its own repeated control.

The OATH snapshot passed 3211 unit cases plus the child repeat, with
five ignored cases: 38500/39623 lines, 6917/7975 condition outcomes and
3248/3275 functions. Eighteen separate ARM Linux profiles pass on that immutable
snapshot with raw exports, feature closures and source hashes. Their default
matches the Mac counters. They include the preflight repair and OATH recovery
cases, preceding the later display/cleanup fixtures; they do not establish an
x86_64 GitHub floor or an actual CI execution.

The current Mac report includes 3216 unit cases plus the child repeat and
five ignored cases. It records 38503/39623 lines (97.17%), 6922/7975 condition
outcomes (86.80%) and 3248/3275 functions (99.18%). Per-file raw results include:

| File | Lines | Condition outcomes |
|---|---|---|
| OATH root | 1263/1306 | 448/488 |
| OATH seal | 98/100 | 6/8 |
| Display presence | 170/170 | 16/16 |
| Display backup | 272/276 | 84/96 |
| Secure PIN | 36/36 | 14/14 |
| Store backend | 88/88 | 14/14 |

The seal test improves its semantic oracle while its raw generic subtotal
remains unchanged. The three complete file subtotals do not count unsupported
language constructs or establish whole-core MC/DC. All reports and selected
runner controls remain local in `target/sqlite-autonomous-20261006/`; no
firmware behavior, protocol capacity, dependency or toolchain pin changed in
this test-only continuation.

## 2026-10-06 Authenticated stored records and command ceilings

Five further command tests cover authenticated configuration and stored-record
failure exits. `authenticatorConfig` accepts a correctly MACed parameter map
of exactly `MAX_RAW_SUBPARA` bytes and refuses the next byte with
`RequestTooLarge`, preserving the stored alwaysUv record and write generation.
The same test passes with alwaysUv and FIPS defaults enabled. Rejecting the
exact limit fails the host-test row in the fail-closed direction. Allowing one
extra byte instead reaches a real slice panic in `puat_subcommand_msg`: 419
bytes exceed its 418-byte buffer. That control demonstrates the guard's
no-panic role; it is not evidence of an unauthorized configuration write.

PIV management-key replacement can commit its sealed key before the final
escrow-revocation write fails. The narrow fault refuses only `EF_PIVMAN_DATA`:
the command returns `6581` with no body, the prior admin bytes remain intact,
and a fresh session mutually authenticates with the new AES-256 key. A healthy
retry clears only the protected flag, retaining another flag and the timestamp;
PRINTED no longer exposes the key. This tests the existing non-atomic contract,
not an old-or-new guarantee for the whole command. MOVE KEY separately refuses
an oversized stored source with `6581`, preserving its full bytes, metadata and
write generation at a headless destination. Restoring the original seal allows
the move, exact seal/metadata preservation and signing in the destination.
Both PIV tests pass under FIPS as well as the default profile.

Credential management refuses an authenticated user-information update when
the selected resident record's ciphertext has been changed. Its identifier
prefix and cached public point are unchanged, and the refusal preserves the
complete corrupt record, output canary and credential-store tag. Restoration
allows the update and enumeration with the same credential ID and new name.
A second test makes the first RP record's tail a single `FF` byte, retaining
its count and hash: it cannot form an AEAD box or a legacy UTF-8 domain.
Authenticated RP enumeration returns `Other` without output or store mutation;
restoration returns the exact domains, hashes and count for both RPs. The RAM
walk cursor is not asserted unchanged: the current begin command advances it
before opening the RP record.

The first credential fixture changed the final write-only silent-tag byte and
observed success. That is fixture diagnostics, retained in
`credmgmt-corruption.log`, not an authentication defect or mutation kill. The
corrected fixture derives its ciphertext offset from `cred_record_box` and
`IV_LEN`. Ignoring the credential-open failure, substituting an empty domain
after failed RP opening, ignoring the final escrow-write failure and clamping
the oversized MOVE source all compile and cause unexpected success through
the actual `check.sh` host-test row. Each restored row passes. Six controls,
including the two config boundaries, retain baseline/mutant/restored logs in
`applet-controls/`; setup and compilation errors do not count as kills.

The remaining bounds below have source-bound explanations. These arguments
retain their raw residuals; the CBOR/Pivman Kani harnesses do not prove the new
stored-record authentication histories.

| Residual | Invariant and scope |
|---|---|
| Config's final subcommand catch-all | The earlier match admits exactly ENABLE_EA, TOGGLE_ALWAYS_UV, SET_MIN_PIN and VENDOR; the request is immutable. |
| Config MAC-buffer bound | With the guard retained, the message is `34 + raw_subpara.len()`, at most `34 + MAX_RAW_SUBPARA`, exactly the allocated capacity. |
| RP tail range in enumeration | Selection requires `RP_PREFIX <= rp_len <= RP_REC_MAX` and copies the bounded buffer into `rp`; later reads modify the other buffer. |
| Credential enumeration/update ranges | The read lengths are clamped to those same `CRED_REC_MAX` buffers before their ranges are selected. |
| PIV metadata head/public range | Successful `slot_public` requires a nonempty head and bounds the EC/cache copy or checks RSA output capacity. |
| PIV public length conversion | The public-key buffer is 512 bytes, within `u16`. |
| PIV metadata response range | EC writes increment the length only through `iter_mut().zip`; the largest RSA body is 521 bytes within its 531-byte buffer. |
| SET MGM KEY header/key ranges | Parsed APDUs have `data.len() == nc`; the preceding checks require `nc >= 5` and then `nc == 3 + klen`. Manually inconsistent `Apdu` structs are outside this argument. |

The default/FIPS `tdes` condition is configuration-dependent rather than
universally unreachable. Its profile evidence stays separate. These local
tests do not change firmware behavior, capacity, dependencies or pins, and do
not complete the whole-core branch or MC/DC criteria.

The final default Mac run passes 3221 unit cases plus the single child-process
repeat, with five ignored cases. Counts use the per-crate result summaries;
combining display names in one set merged distinct cases from different crates.
This corrects the preceding three snapshot case counts by seven each; their
raw coverage maps are unchanged. The final report retains 38505/39623 lines
(97.18%), 6925/7975 condition outcomes (86.83%) and 3248/3275 functions (99.18%).
The two credential-management histories strengthen semantic error oracles
without changing those raw counters: `?` and failed `Option` loading remain
outside the measured Boolean outcomes.

All 27 raw function residuals have a source classification, retained with
coordinates and source hashes in `function-residuals.json`:

| Residual scope | Count | Classification |
|---|---|---|
| FIDO conformance helpers/closures | 9 | `cfg(test)` |
| FS fault, probe and assurance helpers | 11 | Test/test-util or test/Kani projections |
| ML-DSA probe/vector helpers | 2 | `cfg(test)` |
| OpenPGP test-TLV and RSA vector-parser closures | 2 | Test or test-util |
| UI `rsk_slip39_max` and boot `rgb` | 2 | Called only during constant evaluation |
| Native standard-library TLS initializer | 1 | External host test runtime |

No firmware-runtime function was found in this residual list. The raw
denominator remains 3275; this does not classify the remaining 1050 condition
outcomes, unemitted code, other profiles or device-only paths. Unsupported
MC/DC remains unknown. `coverage-final/` retains the current Mac source
selection, feature closure and raw exports; ARM Linux profile reports keep
their separate maps.

The full code gate passes uninterrupted at the OATH snapshot. Formatting,
Clippy and complete host tests pass again after the display/cleanup and final
command fixtures. The full assurance gate passes 2700 tests after reanchoring
the shifted store citation; subsequent citation, run-count, claim and docs
checks pass. The production Rust diff is unchanged from the earlier seven
caught in-diff cargo-mutants cases. These are local results with component
logs, rather than a new full uninterrupted gate on the final test-only tree
or an actual CI run.

## 2026-10-06 Journal decisions and compound byte cuts

Eight host tests extend the public journal operations. Invalid metadata versions,
truncated records and windows wider than the ring cannot expose stale entries.
A valid window crossing `u32` wrap skips a short slot, exports its readable
entries and folds their exact head before scrubbing. Coalescing refuses faulted
metadata, preserves an unreadable prior entry while appending a new event, and
skips unrelated event classes. The display walk preserves its live-window count
while omitting an unreadable slot. Refused checkpoint output and oversized
challenges append no checkpoint event.

The record-cut scrub sweep checks that the fold commit precedes every deletion,
that remount preserves the head and that a healthy retry removes the details
without touching another applet. A separate one-shot metadata-write refusal
allows subsequent deletions to succeed: even there, the scrub must retain every
unfolded detail. A latched power loss alone cannot falsify that guard because
it refuses the later deletions as well.

The existing `power_cut` target has a journal input class. Operation, short/full
window, pre-cut churn, first cut and recovery cut have separate selectors. It
uses the real `SeqStorage` with fresh caches on each remount. An independent
SHA-256 fold constructs the expected history and verifies the exported CBOR,
entry sequence numbers and exact head. An interrupted append retains the old
head or its extension by the new event; a scrub retains the head. Interrupted
recovery, a healthy second scrub and a later append must preserve continuity.
The unrelated record and complete counter partition remain unchanged.

The native release sweep passes every byte budget through each of four clean
operation traces (append/scrub, three/full-ring entries), then every recovery
budget after a zero-byte first cut. It derives each ceiling from measured
program and erase work and reaches both interrupted and completed arms. The
test takes 41.55 seconds after compilation. It does not enumerate the full
Cartesian product of all first and second byte positions; the retained fuzz
inputs cover selected compound histories. The earlier debug sweep was stopped
for cost and remains incomplete, without a semantic failure verdict.

The corpus adapter retains 96 Cartesian histories with local AGPL provenance.
The existing Miri power-cut case calls the same flow; its 45/58 shard passes
all eight execution seeds. The ordinary flavours replay also passes. No new
Miri case, runner, numeric floor, dependency or shipping behavior was added.

The selected controls compile and fail through these runner commands. Each
unchanged baseline and restored source passes:

| Control | Observed semantic failure | Entry point |
|---|---|---|
| Ignore metadata version | Stale `(start, next) = (0, 2)` instead of genesis `(0, 0)` | `check.sh` host-test row |
| Widen the live-window ceiling | A 129-entry window is accepted instead of genesis | `check.sh` host-test row |
| Ignore the refused fold commit | The live head loses the deleted, unfolded details | `check.sh` host-test row |
| Log a refused checkpoint | Short-output refusal changes the head and sequence | `check.sh` host-test row |
| Coalesce another config event class | The unrelated event is changed; no fresh third entry | `check.sh` host-test row |
| Coalesce another run event class | The unrelated event is changed; no fresh third entry | `check.sh` host-test row |
| Delete before committing the fold | Exported body is zero bytes where the live window requires 60 | Actual libFuzzer frozen-input run |

The fresh Mac report passes 3229 unit cases plus the child-process repeat, with
five ignored cases. It retains 38511/39623 lines (97.19%), 6934/7975 condition
outcomes (86.95%) and 3248/3275 functions (99.18%). Journal coverage moves from
294/310 to 300/310 lines and from 58/76 to 67/76 condition outcomes; its 27/27
functions were already covered. These are raw summaries with no exclusions.

`coverage-journal/` retains the measured source, feature closure and raw exports.
`condition-residuals.json` indexes all 1041 raw missing outcomes across 115 files,
with source hashes and raw branch records. Coordinates merged across generic
instantiations are separate from LLVM's summary denominator. This index keeps
unreviewed reachability cases open rather than classifying them as unreachable.
The journal still lacks a full-ring eviction with an absent oldest entry and
deterministic cases for a rejected derived P-256 scalar or eight rejected
candidates. Its fixed 32-byte HKDF output cannot exceed the SHA-256 output
ceiling, but that source invariant does not establish coverage of the scalar
fallback. Unsupported MC/DC remains unknown.

The preceding `linux-final-profiles/` snapshot completes all eighteen ARM Linux
profiles, including display and command-boundary fixtures. Its default counters
match the prior Mac report, before these eight journal tests. It remains separate
from this report and from actual GitHub execution. Local reports and controls
are retained under `target/sqlite-autonomous-20261006/`.

The final 52-target corpus coverage replay passes in both configurations with
unchanged start/end source hashes. `journal-fuzz-coverage/` retains separate
repository-source maps: 20837/32561 lines in default and 20481/32442 in flavours,
including vendored sources. The actual `check.sh` fuzz row also passes the final
corpus, including all 96 journal histories. The complete assurance invocation
passes 2700 tests. These remain local runner results, with whole-plan gaps
retained in the completion table above.

The full code invocation passes, including 919 gate-script tests. Its first
fuzz row preceded the last corpus-adapter addition, so the final-tree verdict
also includes the separately repeated fuzz row and final documentation check.
The latter builds the book and reports zero link errors. Root build-input
hashes differ from the prior applet snapshot only in the new journal test file
and its test-module hook; shipping Rust is unchanged. `journal-results.json`
records the component scopes and `journal-snapshot/` retains the final source,
including untracked build inputs.

## 2026-10-06 OpenPGP revocation and interrupted PIN recovery

The resumed source includes the prior continuation's sparse-ring eviction and
four passkeys-view fixtures. Its fresh default baseline passes 3234 unit cases
plus the child-process repeat, with five ignored cases. It records 38512/39623
lines and 6936/7975 condition outcomes. This baseline includes the previously
unmeasured absent-oldest eviction arm; it is separate from `coverage-journal/`.

Four further tests exercise revocation, retry restoration, compound recovery
and the trusted PIN pad. Empty PUT DATA reset-code handling independently
refuses a failed verifier deletion, committed DEK deletion, staging deletion
or retry-counter write. Every other operation remains healthy. The assertions
check the exact surviving record on the backend after dropping the `Fs` cache,
the completed neighboring deletions, the revoked RAM reset-code status, the
standing admin status and a healthy retry. The same DEK still opens, another
applet's record remains unchanged, and the removed code cannot reset PW1.
Together with the healthy retry, these four single refusals demonstrate the
independent effect of each conjunct in the final revocation guard. They do not
establish MC/DC for the rest of the applet or supply a compiler MC/DC percentage.

VERIFY permits the charging write and refuses only its subsequent retry
restoration, separately for PW1.81, PW1.82 and PW3. It returns `6581`, retains
the spent retry, and grants no access status or session key. A healthy retry
establishes only the requested status, opens its DEK and restores the budget.

CHANGE PIN runs through both PW1 and PW3 with every record-mutation budget from
zero through the measured clean command cost. Each interrupted store is
remounted with fresh caches and authenticated with its standing old or new PIN.
A separate identical history measures recovery's own mutation cost. The sweep
then tests every recovery budget for each first cut, remounts again and checks
the same DEK, the standing PIN, retirement of the target's stage and an unchanged
neighboring applet. A refused recovery wipes the decrypted output. Both PIN
states and both recovery outcomes must be reached. This is the Cartesian sweep
of record boundaries for these two command histories, not a byte-cut sweep of
the NOR backend or coverage of every persistent command.

The PIN-pad case types five digits with output windows of zero, three, four
and five bytes and a fixed four-digit minimum. An explicit Cancel ends entries
that cannot meet the minimum; sufficient windows commit their exact length.
Whole-buffer canaries and presence/LED assertions check bounds and cleanup.
Its generous timeout is only a deadlock bound, not the expected exit.

Seven controls compile and fail through the actual `check.sh` host-test row:
ignoring each of the four revocation results, ignoring the retry-restoration
error, omitting the recovery output wipe and widening the PIN-pad output guard.
The last produces a real bounds panic; the recovery control leaves decrypted
key bytes in a refused result. Every unchanged baseline and byte-identical
restoration passes. `recovery-controls/` retains the separate logs and hashes.
The unfinished passkeys fixtures also detect deletion of a prefix-short resident
record and display of an RP whose domain cannot open, through that same host
row. Their two controls and restored passes are retained in `passkeys-controls/`.
The in-diff cargo-mutants run catches all seven production-line mutations;
new test modules introduce no additional shipping code mutants.

The current default Mac report passes 3238 unit cases plus the child-process
repeat, with five ignored cases. It records 38512/39623 lines (97.20%),
6940/7975 condition outcomes (87.02%) and 3248/3275 functions (99.18%). The
remaining 1035 raw outcomes across 115 files retain coordinates, source hashes
and branch records in `recovery-condition-residuals.json`. Reset projection
outcomes remain in the raw totals despite their verification-only module cfg.
`coverage-recovery/` retains the immutable measurement and feature closure.
The PIN index records two source-bound private-call invariants: all shipping
retry resets pass `force = true`, and stage selection admits only the three DEK
targets. Invalid VERIFY P1, an unprivileged DEK load and malformed stored records
remain concrete open cases; the invariants remove nothing from the raw report.
Unsupported MC/DC, device-only paths and the whole-plan completion criteria
remain open. These additions change only tests; firmware behavior, protocol
capacities, dependencies and compiler pins are unchanged.

The complete uninterrupted code invocation passes on these final Rust inputs.
The complete assurance invocation passes 2700 tests. Their logs are
`check-recovery.log` and `assurance-recovery.log`; the final documentation is
checked separately after recording the results. These are local runner results,
not an actual GitHub execution or a completed release-evidence bundle.

All eighteen configured ARM Linux profiles complete on the same Rust source
hashes as `coverage-recovery/`, with separate maps and actual feature closures
in `linux-recovery-profiles-retry/`. Default matches the Mac line, branch,
function and region counters. The first attempt exhausted Linux's `/tmp`
tmpfs during compilation and ran no tests; its failed report remains in
`linux-recovery-profiles/`. The completed retry uses the disk-backed `/var/tmp`.
No failed attempt is counted as a semantic failure or successful run.

`recovery-results.json` binds the gates, nine runner controls, in-diff mutations,
coverage, complete profile matrix and final documentation to their logs and
hashes. `recovery-snapshot/` retains the source patch and untracked build inputs.
This closes the local verification of this continuation. The remaining criteria
in the completion table still apply.

## 2026-10-07 PIN boundaries, boot decisions and ordinary release images

Fifteen additional host fixtures cover PIN parameters, missing and malformed
records, access-status revocation, boot provisioning and retained passkeys
rendering. VERIFY rejects an undefined P1 without changing a standing session.
Missing query counters report zero; a refused first retry probe cannot bypass
the block enforced by the charging write. DEK loading after logout refuses a
cached session key. Empty and wrong-format committed copies recover only from
a valid stage, and an absent PW1 migration copy preserves its admin counterpart.
A zero-length reset reference cannot install a new PIN, and short retry records
cannot turn partial reset-code revocation into success.

RESET RETRY through both admin PIN and reset code, plus reset-code creation and
replacement, sweep every command record boundary and every recovery boundary
for each interrupted history. Remount uses fresh caches. The standing credential
must open the same DEK; a second interruption and later healthy retry cannot
change another applet. These are record-cut histories, separate from NOR cuts.

Boot tests forbid entropy consumption when verifiers or existing DEK copies
already rule out first-key generation. They cover both intact first-boot copies,
either surviving verifier and orphan reset-code or legacy copies. Rendering
tests independently change list contents, page, total, account identity and UV
protection. Their full-buffer comparisons include deletion and empty-state
transitions. Ignoring any independent update predicate, or omitting the body
clear, fails through the host-test row.

The actual `check.sh` host-test row detects nine PIN policy/recovery controls,
one use of a cached PIN key after logout, eight rendering controls and five boot
controls. Baselines and byte-identical restorations pass. These results are
retained in `pin-policy-controls/`, `pin-revocation-control-after/` and
`display-boot-controls/`. The pre-fixture logout control survived; its corrected
fixture detects the unauthorized DEK load. That surviving attempt is retained
separately rather than counted as a successful control.

The existing `power_cut` input class now runs six OpenPGP commands: PW1 and PW3
changes, both RESET RETRY authorities, reset-code installation and revocation.
It checks the real `SeqStorage`, original DEK, unrelated record and complete
counter partition across command, boot, interrupted recovery and healthy retry.
Revocation also starts with a redundant valid staging copy in half its histories;
the final retry must remove all three code records, zero the reset-code retry
counter and refuse the removed code. The retained corpus contains 576 Cartesian
histories with independent command, state, churn and two byte-cut selectors.

The native release sweep covers every command byte boundary for each clean
trace, then every recovery boundary after first cuts at zero, midpoint and the
last incomplete command byte. Each command reaches interrupted/completed and
refused/successful recovery arms. This is not the full Cartesian product of
all first and second NOR byte positions. The same histories are called by the
existing Miri power-cut shard, which passes its eight execution seeds. The
flavours corpus coverage replay passes separately. A frozen libFuzzer input
detects omitted PIN staging by loss of the standing credential; another detects
omitted reset-code stage deletion by the surviving encrypted record. Their
baseline and restored executions pass.

The final default Mac measurement passes 3253 unique unit cases plus the one
child-process repeat, with five ignored cases. It records 38530/39623 lines
(97.24%), 6971/7975 condition outcomes (87.41%) and 3248/3275 functions (99.18%).
The passkeys renderer has 50/50 condition outcomes, 16/16 functions and 369/372
lines; its three raw line residuals remain visible. OpenPGP boot has 57/64
condition outcomes; PIN handling has 185/202. These module results do not
establish whole-core coverage or MC/DC. `coverage-openpgp-final/` retains the
source selection, feature closure and raw exports. The 1004 raw missing outcomes
across 114 files retain their coordinates and source hashes in
`openpgp-final-condition-residuals.json`, including verification-only code.

The image matrix takes its fourteen package names from `release-build.yml` and
their features and board geometry from `nix/firmware.nix`. Every ordinary
optimized build is partitioned with `pt.sh`; none enables `no-touch` or signing.
Thirteen images execute the same contracts: advertised algorithms and PIN
policies; rejection of short/trivial PINs in the strong profiles; a valid PIN
persisting across reboot and authorizing a freshly negotiated token; real
UPNEEDED followed by CANCEL; factory OpenPGP admin verification; independently
computed OATH HMAC and persistence across another reboot. Shared source hashes
match the current Mac coverage snapshot.

| Release configuration | Local image result |
|---|---|
| default, PQC, FIPS and FIPS+PQC | All four protocol exercises pass |
| strong-pin and strong-pin+PQC | Both pass, including the stronger PIN refusal arms |
| always-uv and always-uv+PQC | Both pass, with alwaysUv advertised |
| strict-up and strict-up+PQC | Both pass, including an up:false assertion that requires emulated touch |
| 2 MiB, 16 MiB and strict-config | All three pass |
| display | Ordinary 16 MiB build and partitioning pass; panel/touch-controller execution is outside this image laboratory |

These are locally built unsigned ELF artifacts, not Nix release provenance or
device measurements. The 2 MiB image uses the existing 896 KiB main-store preset;
other configurations retain their declared geometry. No capacity, dependency,
compiler pin or shipping behavior changes in this continuation. The first
matrix attempt used the wrong factory OpenPGP PIN in its helper; its failure is
retained as a harness error, separate from the corrected protocol passes.

The same matrix exercise detects an ordinary ELF built without `strong-pin`
when that declared profile requires a six-code-point floor: the observed floor
is four. The correct strong-pin ELF passes before and after the substituted
artifact, with fresh stores. `shipping-image-controls/` retains this control,
the ELF hashes and the actual protocol results. This checks artifact selection
as well as successful compilation; it does not cover every omitted build flag.

The existing `fuzz-all.sh` power-cut shard completes in default and flavours
with a nominal 300-second budget, respectively executing 50214 and 8843 inputs
without a crash and adding 409 and 23 retained corpus units. Both source-hash
snapshots remain unchanged. These counts cover the whole power-cut target,
including older input classes, rather than only the new OpenPGP class.

Timing is not calibrated by these runs. The flavours invocation's Python
monotonic duration is 103.23 seconds while libFuzzer reports a 550-second slow
unit. Replaying that saved 14-byte reset-class input in the same flavours
configuration completes successfully in 0.92 seconds by both monotonic and
wall clocks, with no reported slow unit. The discrepancy is retained in
`openpgp-campaigns/` and `slow-unit-replay/`; it establishes neither a repeatable
firmware latency defect nor an accurate campaign-duration/throughput baseline.
No resource threshold is changed from these measurements.

The ordinary-image policy continuation exercises a successful registration
with an emulated BOOTSEL pulse only after typed UPNEEDED. For `up:false`
assertions, default and strict-config answer without a presence request;
strict-up and strict-up+PQC request and receive the pulse. All four keep the
raw request's UP flag clear, set UV for the PIN authorization and produce a
signature independently verified by Python cryptography. The first helper
attempt incorrectly expected strict-up to set UP; that expectation was fixed
against the existing wire contract, and its failed attempt is retained.

HID Management WRITE CONFIG changes the DeviceInfo flags from `00` to `40`
and persists them across reboot in the three permissive images. Strict-config
answers CTAPHID ERROR/INVALID_CMD, leaves its whole DeviceInfo unchanged and
retains flags `00` after reboot. Substituting the ordinary default ELF for
either strict image fails the corresponding presence or refusal oracle.
Correct strict images pass again on fresh stores after those controls.
`shipping-policy-branches/` binds the results to the same ELF and emulator
hashes as the matrix. Together with the preceding host, fuzz and image controls,
this continuation detects 28 semantic controls. It does not complete whole-core
mutation testing or the unexecuted condition outcomes.

The full uninterrupted `check.sh` invocation passes on these final Rust and
fuzz inputs, including 920 gate-script cases. The full assurance invocation
passes 2700 tests. The final book builds with zero link errors after recording
the results. All seven in-diff production mutations are caught on this final
host-test selection. `openpgp-final-results.json` binds those verdicts, the
28 controls, raw coverage, separate image exercises and campaigns to their
component logs and hashes. `openpgp-final-snapshot/` retains the source patch,
untracked build inputs and local drivers; the final corpus archive retains the
accumulated inputs. These local results do not close the remaining criteria
in the completion table or establish actual CI/release provenance.

## 2026-10-07 PIV cache identity and boot-repair failures

The resumed default measurement includes fifteen new cases: five PIV service
failures, four OpenPGP boot-repair histories, five public-cache regressions and
a headless MOVE history. Latched key-read faults at the outer and protected
management-key reads return the precise status with no response bytes, no
replacement and no lost standing PIN status. RSA completion refuses a missing
latched root without changing its output or slot. Empty fixed objects retain
their declared refusal or CHUID synthesis; absent/short management metadata
cannot replace the sealed key. A refused unblock re-arm preserves the PIN and
retry record, grants no access and permits a later healthy retry.

OpenPGP boot leaves unidentified short reset-code records and their DEK copy
untouched. Short C4 records repair only existing max-length bytes; missing
retry slots refuse authentication instead of inventing a budget. Restoring the
complete status record reopens the same DEK. Each refused status repair retains
its old bytes and reports a storage error. A Cartesian record-cut sweep drives
RC-counter repair, max-length repair and legacy sex-code repair, interrupts the
next recovery at every remaining boundary and remounts again. It reaches both
failed/successful command and recovery arms, preserves both PIN verifiers and
DEK copies, and becomes idempotent after a healthy boot.

The MOVE cache case reproduced a firmware bug. With an absent source point
cache and a destination orphan cache, MOVE transferred the correct sealed key
but GET METADATA published the orphan point. The same failure appeared after
GENERATE/IMPORT or F9 recreation when refreshing an older point cache was
refused. The assertion compares metadata with the actual key's independently
derived public point; the MOVE case also verifies a signature under that point.
These are wrong-key-identity failures, separate from compiler or helper errors.

Key replacement now retires the old public point and origin through the shared
slot helper before committing a key. All eight replacement routes refuse a
failed cache retirement before changing the key; the boot F9 writer uses the
same helper. Unconditional removal also covers a truncated boot walk whose
present cache missed the orphan. MOVE validates the source length before any
retirement, retaining its refusal-without-mutation contract. Certificates and
record formats keep their established contracts; existing valid keys are read
as before. The firmware build counter advances to `0x0A8E`; protocol, guide
and changelog text follow the change.

The existing read-fault GENERATE sweep identifies its intentional head-only
metadata fallback at the third EF_META read, formerly the second. The added
cache retirement accounts for the extra probe. Its observed failure remains
the same 15-byte head-only record, and its other refusal/whole-record assertions
are unchanged. This is a reanchored fault position, not an erased verdict.

Ten semantic controls compile and fail through the actual `check.sh` host-test
row on a private source snapshot; baselines and byte-identical restorations
pass. They include conditional/omitted cache retirement, ignored retirement
errors, omitted F9 cleanup, invented management metadata, accepted empty data,
ignored unblock/boot-repair errors and RSA sealing under the public serial after
a latched-root failure. Their logs preserve each actual assertion and direction.
The in-diff cargo-mutants selection tests eleven variants: eight caught and
three unviable because `Sw` has no `Default`. Those three are compiler refusals,
not semantic kills or survivors. No test-count floor or compiler pin changes.

The new default Mac report passes 3268 unique cases plus the child repeat, with
five ignored cases. It records 38541/39627 lines (97.26%), 6980/7975 condition
outcomes (87.52%) and 3248/3275 functions (99.18%). Its raw denominator includes
verification helpers; the remaining 995 outcomes are not exclusions or a
completed reachability review. `coverage-service-faults/` under
`target/sqlite-autonomous-20261007/` retains the measured source, feature closure
and raw exports. Separate source-bound Linux profiles and image results retain
their own completion records.

`service-condition-residuals.json` preserves all 995 raw missing outcomes across
114 source files, the 1086 missing function-group summary lines and 27 unexecuted functions.
Sixteen condition coordinates have source-invariant reviews, with their current
source hashes, supporting code/tests and limits. They include the exact-width
EC generator, the finite PIV point roster and command dispatch, exact import
widths, clamped metadata lengths, the outer GET DATA PIN gate and boot status
provisioning before settlement. All other
condition coordinates remain open. The earlier function classifications match
the current source bytes and coordinates; no exclusion changes the percentages.

The index also separates reviewed whole-file helper modules by their actual
`cfg` declarations: conformance fixtures, concrete reset/cache projections,
vector parsers and the OpenPGP test TLV helper. It retains each declaration and
parent source hash. Other files can mix runtime code and verification helpers;
they remain unclassified at file scope, and no production-only subtotal is
inferred from a filename or from these partial reviews.

Re-exporting JSON from the retained profile data gives identical parsed coverage
data and totals. LCOV's DA records merge a whole source file: 38327/39047 mapped
lines, with 720 zero-count entries. LLVM's summary instead adds the line counts
of function groups, so overlapping functions and closures need not have the same
denominator. The raw summary remains 38541/39627; neither scope replaces the
other. [LLVM's report aggregation](https://github.com/llvm/llvm-project/blob/llvmorg-22.1.6/llvm/tools/llvm-cov/CoverageReport.cpp#L414-L437)
and [LCOV exporter](https://github.com/llvm/llvm-project/blob/llvmorg-22.1.6/llvm/tools/llvm-cov/CoverageExporterLcov.cpp#L78-L88)
use these separate paths.

The local `line-scope-probe/` reproduces 16/16 summary lines over 15/15 file
lines with one overlapping closure. Its two generic instantiations take opposite
arms of the same condition: each retains an unexecuted arm, while their coordinate
union has both sides. The raw summary is 5/6 outcomes and the union is 6/6.
This calibration explains why merging coordinates cannot erase raw residuals or
establish MC/DC. The first probe helper looked for the generic condition one line
too late; the corrected lookup inspects the actual emitted condition records.

Fresh host-tool measurements use the same pinned nightly and separate build
directories. CLI passes 406 cases and retains 3640/4618 statements and 560/1012
arc outcomes. TUI passes 56 cases and retains 1637/3424 lines, 192/302 condition
outcomes and 150/294 functions. The current emulator passes 206 cases and records
3961/6912 lines, 720/1262 outcomes and 411/726 functions, including the retained
host TLS helper. `host-tools-retry/residuals.json` indexes each scope separately,
including raw test-fixture entries; these figures are not firmware coverage.
The first local helper selected stable rustc, and its later emulator link lacked
the default shell's SDL2 library path. Both infrastructure failures are retained;
the completed run checks the pinned nightly and carries the default SDL2 inputs.

The full code gate passes on these Rust inputs, including 920 gate-script cases.
The full assurance gate passes 2700 cases. The default report and local controls
remain evidence for their measured source selection, separate from execution in
GitHub CI or release provenance.

All fourteen ordinary optimized release-flavour builds complete on the same
source inputs, with thirteen image protocol passes; display retains build and
partitioning evidence only. The matrix uses no `no-touch` feature. A separate
partitioned default laboratory build explicitly enables `no-touch` and passes
the full operation selection against both the freshly built native emulator
and the actual ARM firmware image. Its reports contain 110 native/119 image
entries, including backup and refusal histories, independent signatures,
PIV/OpenPGP RSA-2048/3072/4096 generation with core1, secret-residue controls and
OTP operations. The measured core0 maximum is 94316 bytes and core1 maximum
8416 bytes in this selection; these are emulator observations, not silicon
measurements or bounds for all workloads. Both RSA-4096 operations leave no
posted core1 job, complete wind-down and retain zero factor-residue matches.
`shipping-images/` and `image-operations/` bind each result to its ELF/emulator
hash. The native operation binary includes the current PIV implementation;
the ordinary matrix retains its separate image-transport binary identity.

The refreshed ARM Linux matrix completes all eighteen declared host profiles,
each with a successful nonempty test run, complete manifest and separate raw map.
Every profile's source-hash map exactly matches the current Mac measurement;
feature closures remain profile-specific. The reports are not unioned, and the
ARM VM does not stand for the x86_64 GitHub lane or device interoperability.

`coverage-replay/` preserves the merged profile data and all 28 executed unit
binaries with hashes. A direct export from those saved inputs reproduces every
raw total, per-file integer summary, condition record and segment. Some derived
display percentages differ only in their last floating-point digits; both
versions match the same exact integer ratios. The first replay helper required
identical display decimals and stopped despite identical counters/maps. Its
failed attempt and the corrected integer/ratio checks are retained separately.
The final source snapshot and `service-results.json` retain the three new test
files, working patch, local drivers and component hashes. These local results
close the profile-refresh item, while the remaining completion criteria in the
table stay open.

## 2026-10-07 F9 certificate recovery and interrupted identity provisioning

Fifteen host cases drive the PIV SELECT and command paths through certificate
write, read and retirement failures. They reproduce the missing-certificate
history after a committed key, a preceding certificate surviving F9 recreation,
and stale public caches left by older firmware. Both-present historical pairs
are included: a current key with its predecessor's certificate, and a matching
certificate with a preceding cache. Independent X509 parsing checks the
metadata point, CA self-signature and a generated slot's attestation signature.
Malformed SPKI tags, unused-bit prefixes and truncated objects cannot preserve
those broken fixtures. Matching certificates survive cache-only repair.

SELECT now compares the device-owned certificate point and public cache with
the sealed P-384 key. It preserves an existing key, retires a preceding public
record before repair and removes an older certificate before a replacement key
is committed. The bounded SPKI extractor uses the existing TLV iterator; it
does not perform general certificate validation. No dependency, record format,
capacity or compiler pin changes. The firmware build counter is `0x0A8F`.

An unreadable or non-P-384 F9 makes SELECT answer `6581` without regenerating
the key. A refused F9 root migration preserves its key, certificate and PIN/PUK
records while other slots migrate; a later healthy boot restores selection.
Two earlier OTP fixtures needed their actual boot order and wrong-root refusal
made explicit. Their PIN/PUK refusal and at-rest re-arm assertions remain.
The dispatcher retains selection even when SELECT refuses, so subsequent raw
APDUs still reach the command handlers and their own gates. This continuation
does not introduce applet quarantine after a failed SELECT.

The existing `power_cut` target adds six F9 histories: first provisioning,
recreation, missing/empty certificate repair and the latter two with a legacy
stale point. Its 288 retained inputs vary entropy, churn and two byte-cut
selectors independently. The native sweep cuts every operation byte on each
clean trace, then every recovery byte after first cuts at zero, midpoint and
the last incomplete operation byte. This is not a Cartesian sweep of every
first and second NOR position. It reaches interrupted/completed operation and
recovery arms in every history.

After both remounts, before any repairing SELECT, the oracle checks all owner
gate records, an unrelated value and metadata entry, and the complete counter
partition. Every committed F9 key survives subsequent recovery byte-for-byte.
Healthy GET METADATA is compared with an independently opened sealed key;
the final certificate point must name that key and provisioning becomes
idempotent. The existing Miri power-cut shard passes all eight configured seeds.

Nine semantic controls compile and fail through the actual `check.sh` host-test
row on a private snapshot; baselines and byte-identical restorations pass.
The in-diff mutation run tests 26 variants: 18 caught, six compiler refusals and
two survivors. Three compiler refusals require `Sw: Default`, and three try to
introduce `Vec` into the no-alloc module; these are not semantic kills.
Both survivors change the object buffer margin. The fixed F9 template has DER
at most 546 bytes and a wrapped object at most 555, below both mutated buffers
(1520 and 24576). Their F9 protocol/state outcomes are equivalent. Multiplication
adds 23024 stack bytes; host mutation results do not establish equivalent
embedded resources. `mutation-review.json` retains the bound and this limit.

The default Mac measurement passes 3283 unique cases plus the child repeat,
with five ignored cases. It records 38580/39667 lines (97.26%), 6997/7993 condition
outcomes (87.54%) and 3251/3278 functions (99.18%). PIV provisioning has 79/84
outcomes and 33/33 functions; its X509 wrapper has 7/8 outcomes and 6/6 functions.
The 996 raw missing outcomes, function groups and LCOV zero lines remain in
`attestation-recovery/condition-residuals.json`; no exclusion changes the raw
denominators. `coverage-attestation-verified/` retains the measurement and maps.

The ordinary image matrix rebuilds all fourteen release flavours, partitions
them and passes thirteen protocol exercises. Each passing image additionally
checks the F9 metadata/SPKI binding, independently verifies its self-signature
and generated P-256 leaf, and preserves the same CA bytes and point across
reboot. Display retains build/partitioning evidence only. These unsigned local
ELFs do not establish Nix release provenance or silicon measurements.
The first two image helper attempts misparsed multi-field TLVs; their failures
are retained separately from the corrected protocol passes.
Separate per-APDU measurement windows exercise F9 in default, FIPS and 16 MiB
ordinary images. Existing SRAM-bound assertions pass; observed core0 maxima
are 20976, 20936 and 20976 bytes. These selected emulator observations do not
bound other workloads or establish resource equivalence of the buffer mutants.

The nominal 300-second default and flavours campaigns execute 42635 and 44260
inputs without a crash, adding 252 and 267 corpus units. These are whole-target
counts, including older input classes. The first batch also completes 39836
flavours inputs before rejecting its full-source check. Miri and that batch's
full-source wrappers reject changes to two unit-only PIV fixture files. The
underlying runners passed and their compiled production/fuzz inputs stayed
byte-identical; `compiled-scope-validation.json` records that narrower scope
without hiding the rejected full-source verdicts. A later fixture comment was
corrected against the dispatcher's actual selection behavior.

The complete uninterrupted code gate passes on the final behavior and fixtures.
All eighteen ARM Linux profiles complete with separate raw maps and feature
closures matching the Mac measurement. Reconstructing the measured fixture
from HEAD plus its retained patch confirms that the later dispatcher clarification
changes only two comment lines. `source-comment-drift.json` retains that check;
the measured fixture remains saved rather than silently replacing its hash.
The assurance results and retained component hashes have their own source
selections. Their scopes do not complete MC/DC, remaining failure histories,
display/device execution or actual CI/release evidence.
The full assurance invocation passes 2700 cases. `results.json` under
`target/sqlite-autonomous-20261007/attestation-recovery/` binds the local checks,
profiles, image windows, controls, mutations, coverage and retained corpus to
their logs and hashes. Its `whole_plan_complete` remains false; the completion
table above retains the outstanding criteria.

## Persistent writes and a second interrupted recovery

The command/recovery extension is complete for the persistent write families
listed below. The inventory follows the applet dispatchers and their storage
writers, including panel calls to the same public persistence helpers. An
operation without a boot repair keeps its committed prefix through two fresh
stores; completing it requires the owner's authorized repeat command. A
read-only recovery is asserted as such, rather than given an invented write.

`rsk_fs::cut::sweep_restarts` arms each first record budget, forks independent
copies of the resulting medium, and arms each recovery budget **before**
constructing and scanning the next `Fs`. A healthy final boot runs the same
recovery and oracle. Both loops have a 64-mutation ceiling and fail if an
uncut command or uncut recovery pass is never reached. Best-effort commands
can report success after a refused write; the sweep uses the medium's cut
witness rather than that status as its stopping condition. The older
`sweep_recovery` helper now also requires an uncut second pass for every first
state. Final oracles assert semantic completion; controls include a repair
exceeding the ceiling.

| Area and persistent operations | Recovery and committed-state oracle | Tests |
|---|---|---|
| Shared DeviceInfo: merge, arm/replace/clear configuration lock, legacy lock cleanup | Authorized owner replay preserves whole lock/config records, rejects wrong or absent codes before repair, and retains unrelated TLVs and records. Plaintext cleanup is retried at boot. CCID management and its non-CCID helper have route tests, including strict-config. | `rsk-devconf/lock_recovery_tests.rs`, `rsk-mgmt/restart_tests.rs`, FIDO vendor configuration tests and OTP DeviceInfo row |
| FIDO makeCredential: create and replace resident records, RP counts, per-credential counter | Boot settles RP records. A surviving preceding key retains its counter, including the legacy global-counter fallback; the new identity permits the declared partial replacement prefix. A completed replacement starts at 1. Neighbor credential/counter and metadata stay intact. | `rsk-fido/credential_restart_tests.rs`, `power_cut_credential.rs` |
| FIDO credential management and panel deletion/user update | Boot settles RP counts and orphan nicknames; retained credentials, their user identities and unaffected neighbors remain usable. | `credmgmt_recovery_tests.rs`, `credmgmt_tests.rs`, `passkeys_tests.rs` |
| FIDO ClientPIN SET, CHANGE, PIN-token and permission-token requests, built-in UV 0x06, local/device PIN set and verify | Cold state discards volatile grants. Real seed boot remints a revoked persistent grant; it must differ from the old grant after PIN/policy change. Correct/wrong attempts preserve the allowed retry depletion, and the independent device PIN leaves FIDO's grant unchanged. Both PIN protocols run. | `clientpin_restart_tests.rs`, `clientpin_policy_restart_tests.rs` |
| FIDO forced/minimum PIN policy, alwaysUv, enterprise attestation enable and RP list | A forced policy never keeps its old grant; the remint boot is cut too. Clearing FORCE_CHANGE follows the new verifier and preserves the minimum/RP hash list. Other settled one-record policy boots are read-only. | `config_tests.rs`, `clientpin_policy_restart_tests.rs` |
| FIDO/U2F getAssertion, getNextAssertion and AUTHENTICATE | Only an acknowledged signature requires the durable advance; it verifies independently and reports the preceding count. Resident counters stay independent. A U2F handle uses one global sequence across U2F and CTAP2. Fresh state loses the getNext walk. Strict-up refuses don't-enforce without a write across both boots. | `getassertion_restart_tests.rs`, `u2f_restart_tests.rs` |
| FIDO global largeBlob array, per-credential largeBlob extension, RP nickname create/replace/clear | Whole old/new values, credential-bound blob authentication and unchanged neighbors. The full largeblob-ext assertion allows the documented blob-before-counter prefix but checks signature, count and written flag on completion. Nickname clear retains its best-effort delete contract. | `largeblobs_tests.rs`, `largeblobext_restart_tests.rs`, `getassertion_restart_tests.rs`, `passkeys_restart_tests.rs` |
| FIDO seed load/rekey, backup finalization, RESET, soft-lock enable/disable, attestation import/clear | Boot repairs the seed's certificate without changing a committed identity. RESET and import use fresh owner authorization for replay. A disable interrupted with both seed forms uses the real enable → unlock → disable owner route. Attestation import retains its chain-before-key prefix; reset preserves organization identity and gates over surviving secrets. | `vendor_recovery_tests.rs`, `vendor_restart_tests.rs`, `reset_restart_tests.rs`, `power_cut_backup.rs` |
| FIDO seed, attestation key and persistent grant migrations, PIN-wrapped seed, RP sealing; audit enable/disable/append/scrub | Older CBC, pre-OTP AEAD and both PIN-wrap root generations retain their plaintext identity. Pre-OTP replacement rearms the scrub; an OTP-rooted wrap leaves the completed marker intact. Settled migrations are write-free. Journal repair preserves authenticated chain continuity and append position. | `seed_restart_tests.rs`, `credmgmt_recovery_tests.rs`, journal tests, `power_cut_journal.rs` |
| PIV regular and retired EC keys, RSA import/generation finish, MOVE/delete, fixed and pooled data objects | Regular boot does not repair a missing key head. Headless survivors cannot authenticate or attest; a new head has the intended policy/origin. MOVE retains its non-atomic prefix and certificate behavior. Object bytes are whole old/new values. RSA persistence uses a prepared valid result; existing generation tests cover the generator wiring. | `restart_tests.rs`, `restart_repair_tests.rs`, `keygen_bounds_tests.rs` |
| PIV SELECT provisioning, F9 key/public/certificate, legacy management head, management-key rotate and protected escrow | Boot and owner replay are cut independently. F9 key/certificate points match. Newly enabling protection requires the new management tuple; an escrowed rotation retains protection over the old key until replacement commits. Policy, timestamp and unrelated flag bits survive. | `restart_repair_tests.rs`, `mgmkey_restart_tests.rs`, `mgmkey_tests.rs`, `power_cut_piv.rs` |
| PIV VERIFY, PIN/PUK CHANGE, UNBLOCK, SET RETRIES and RESET; pre-OTP seal migration | Whole verifiers and exact permitted retry prefixes; reset cannot expose surviving keys under factory gates. Owner reset replay blocks references through real commands. Migrations retain key and management identities and rearm the scrub. | `restart_tests.rs`, `restart_repair_tests.rs` |
| OpenPGP VERIFY, CHANGE, RESET RETRY, reset-code create/replace/clear and boot initialization/compatibility repair | Both old/new PIN authorities and all staged DEK wrappers are considered. Authenticated obsolete public-reset wrappers finish cleanup across two cuts; unknown or unread orphan records stay preserved. Boot keeps the surviving DEK. | `pin_recovery_commands_tests.rs`, `init_restart_tests.rs`, `power_cut_openpgp.rs` |
| OpenPGP ordinary/private DOs, fingerprints/timestamps, UIF/password status, certificates and AES replacement | Whole record values, PW2 ownership for private DO1/3 and fixed widths for fingerprint/timestamp writes. Valid empty Sex/UIF writes are followed by a separately interrupted boot reseed. Certificate occurrence neighbors and the owner DEK remain unchanged. | `restart_commands_tests.rs`, `restart_metadata_tests.rs` |
| OpenPGP EC generation/import, RSA import/generation finish, algorithm invalidation and PSO signature count | New public DO implies new private key; imported-origin marking precedes key commit. Generated-origin/AES tails retain their best-effort contract. SIG reset follows publication. A changed attribute has no old key/public DO, and a returned signature has a committed counter advance. RSA finish uses a prepared valid key rather than generating primes at every cut. | `restart_commands_tests.rs`, `restart_metadata_tests.rs` |
| OpenPGP KDF single/three-salt/on/off, TERMINATE and ACTIVATE | KDF replay chooses the password matching the committed verifier, then uses real VERIFY. It does not burn extra attempts by guessing both values. A terminated marker keeps normal dispatch closed until ACTIVATE completes the wipe/reseed; unrelated applets remain intact. | `kdf_restart_tests.rs`, `lifecycle_restart_tests.rs` |
| OpenPGP attestation root and certificate repair, lazy EC/AES32/RSA CFB upgrades | Repair derives public identity and certificates from the surviving readable signer. New-key commit first retires the old certificate. Independent root/leaf signature checks, read-fault refusals and no-entropy repair controls remain. Both older RSA plaintext layouts and both loaders settle without rekeying or another write. | `attest_restart_tests.rs`, `keys_restart_tests.rs` |
| OATH PUT/DELETE/RENAME, HOTP and increasing bulk updates, access code, OTP-PIN and RESET | Per-record prefixes and exact factors/retry budgets; neighbor credentials and metadata remain. Owner reset replay preserves gates until secrets retire. Plaintext and pre-OTP credential/PIN layouts are retried under the corresponding authority. VERIFY_CODE is read-only. | `rsk-oath/restart_tests.rs`, `restart_migration_tests.rs` |
| OTP four slots and dedicated-slot writes, SWAP, NDEF/scan map/device config, HOTP/Yubico counter reservation and migrations | Boot does not replay SWAP. Its allowed loss/duplication prefixes are explicit, rather than falsely atomic. Counter reservations retain positions across initial boot and session wrap. Older slot formats preserve full counter/tail bytes. Best-effort auxiliary APDUs have healthy effect witnesses. | `rsk-otp/restart_tests.rs`, `restart_migration_tests.rs` |
| Shared PHY save/merge/update, vendor LED/config counter, rescue certificate/PHY/device-key persistence | Whole records and unchanged board fields/neighbors. Missing LED/device keys provision through their real entry points; existing identity is inspected before replay without generating it. Older rescue keys retain their scalar across both migration cuts. | `rsk-phy/restart_tests.rs`, `rsk-vendor/restart_tests.rs`, `rsk-rescue/restart_tests.rs`, `keydev_restart_tests.rs` |
| Panel factory wipe | The storage wipe uses the actual device caller's survivor, seed and gate predicates. Every gate remains while any applet secret survives; organization attestation survives the completed wipe. Recovery is an explicit owner retry. This is persistence evidence, not execution of a display image or a physical power cut. | `rsk-device/factory_restart_tests.rs` |

The inventory excludes buffer/encoder `put` methods, read-only commands,
volatile RTC/session state and maintainer-only fuse writes. Older synthetic
AES-CFB widths below 32 do not run a migration write: that loader only reseals
the 32-byte legacy layout older GENERATE produced. These dispositions are
about reachable persistence paths, not exclusions from raw LLVM coverage.

The real NOR `power_cut` target covers seed/rekey, journal, OpenPGP PIN, PIV F9,
DeviceInfo and resident-credential histories. Diagnostics remount a **clone**;
they cannot heal the medium before its second cut. Actual recovery budgets
include mount repair and applet recovery. Deterministic native tests walk every
command program/erase byte and every recovery byte at three representative
first positions per trace. This is not the Cartesian product of all byte pairs.
The record sweeps exercise the corresponding pairs within their 64-mutation
bound; neither model establishes arbitrary hardware interruption coverage.

Three firmware defects were reproduced and corrected in separate commits:
obsolete OpenPGP public-reset wrapper cleanup (`02a84a962e32`), attestation
repair accepting records from different signers (`a28561744292`), and resetting
the preceding resident credential's counter before its replacement committed
(`26c113007fbc`). Their regression controls fail on the preceding code.
In-diff mutation runs report respectively 3 caught/1 unviable, 15 caught/4
unviable and 2 caught/1 unviable, with no survivors; unviable builds are not
test kills. Firmware changes advance `bcdDevice` through `0x0A95`.

Per-group host suites, affected-profile rows and host/fuzz clippy runs accompany
the signed local commit stack. Native byte-sweep, Miri, regression/control and
mutation logs are retained in `target/recovery-matrix-20261008/`, together with
the exact commit/file ledger. This extension does not implement MC/DC, repeat
the earlier raw coverage measurement, close the remaining Phase 3 fault kinds,
or claim device/display execution.

The final gate verdict is composed. `check-final.log` contains the passing
prefix; `check-resumed.log` repeats the fido-conformance row after correcting
the test's strict-up expectation, and `check-resumed-2.log` completes the delete
dispositions and remaining rows. The default/strict-up U2F controls and final
PIN-policy completion oracle have additional passing test/clippy logs.
Assurance similarly resumes after reviewed citation updates and regeneration
of its existing pages; its final script battery passes all 2700 cases. The
updated deleter registry also passes its 43 direct controls. No failed row
remains unresolved and no gate, dependency or toolchain pin was weakened.

The new credential NOR class passes its full deterministic native byte sweep.
Its initial Miri batch passes seeds 0 through 7; after strengthening the final
RP/count oracles, the complete selected trace matrix passes a further Miri run
with seed 0 and strict provenance. Those runs do not stand for arbitrary
power-loss timing, other fault kinds, or all supported profile combinations.


## Storage fault matrix

The remaining fault kinds were exercised through the actual two-partition
`SeqStorage` and through applet entry points. `FaultFlash` wraps the store tests'
NOR mock; byte-cut histories use a separate `MockFlashBase` implementation.
Both drive the real backend. The fault fixture counts read/program/erase occurrences
and records whether each independent fault fired. One-shot and latched refusal,
dropped mutations and partial mutations are distinct controls. Tests permit an
old or complete new value after an error: failed readback can follow commitment.
An error is not a rollback receipt.

| Fault family | Observable contract and exercised boundary | Evidence |
|---|---|---|
| Failed reads, including readback and a second failed inventory scan | A failed lookup is not confirmed absence. An incomplete dynamic inventory advertises zero free capacity and refuses admission until a complete rescan. Main/counter routing and unrelated owners remain intact. | `rsk-store/src/nor_fault_tests.rs`, `nor_damage_capacity_tests.rs`, `rsk-fs/src/fs_tests.rs` |
| Refused, dropped or partial erase | Verify the complete erased window, including its last word; retain live data and the counter partition during main-ring scrub. Failed scrub cannot latch the at-rest marker. Healthy retry completes the intended scrub. | `nor_fault_tests.rs` |
| Successful status without programming, partial program, failed program readback | Compare programmed bytes before accepting success; cover both partitions, overwrite/insert/tombstone and chunks beyond 256 bytes. A complete write followed by read failure is visible after recovery; Fs invalidates derived caches and reconciles its inventory before reuse. | `nor_fault_tests.rs`, `verified_flash.rs` |
| Physical and logical capacity exhaustion | Fill each real NOR partition to `FullStorage`; retain every acknowledged owner and the unrelated partition, remove an entry and retry. At the unchanged 1280-file logical cap, an uncertain committed insert and another scan fault cannot authorize one more entry. | `nor_damage_capacity_tests.rs`, `nor_fault_tests.rs` |
| Truncated and corrupt visible security records | The tested distinguishably malformed layouts preserve owner material rather than minting a seed, DEK, factory verifier or F9 key. Their PIN/code gates refuse unauthenticated access; PWS refuses plaintext, counters refuse restart, malformed UIF requires touch and ATTEST refuses padded subject claims. Healthy unrelated PIN and DEC/AUT attestation controls remain usable. Valid legacy/default collisions remain below. | FIDO `seed_damage_tests.rs`, `clientpin_damage_tests.rs`, `config_tests.rs`; PIV `stored_damage_tests.rs`; OpenPGP `init_damage_tests.rs`, `stored_damage_tests.rs`, `attest_damage_tests.rs`; OATH `stored_damage_tests.rs` |
| CRC-invalid NOR payload | Flip every value payload byte of a current record, with and without an older copy, in both partitions. Damaged bytes never escape as unchecked data; a neighbor survives and an owner replacement remains possible. The permitted old/absent answer has the limitation described below. | `nor_damage_capacity_tests.rs` |
| Combined faults | Read refusal followed by refused programming, and committed-write readback refusal followed by another failed scan. Both rules must actually fire; a latched first read that masks the second fault is not combination evidence. Clear faults, reopen or rescan and check whole records, neighbors, generation and admission. | `nor_damage_capacity_tests.rs`, `nor_fault_tests.rs` |
| Verification capture and decoder | PIN and alwaysUv widths 0,1,34,35,36,255,256 and the current maximum remain exact through runtime capture and JSON. Actual TLA Beta classifies present PIN material as configured and malformed present UV overrides as required. Restoring old predicates fails named invariants through the copied existing gate row. | `rsk-device/src/ctap_tests.rs`, `tools/emu/src/security_trace_tests.rs`, `scripts/tests/test_security_trace_damage.py` |

Five firmware fix groups were reproduced before repair: unchecked NOR success
and uncertain-write caches (`74b5e8d3d031`), damaged FIDO state
(`bd3e1859514e`), PIV factory reprovisioning (`11b95b7ba431`), OpenPGP gates,
counters and attestation fields (`f363a1f9`), and OATH gates/empty-key validation
(`246b4966`). The applet controls use actual SET PIN, SELECT, VERIFY, PSO, ATTEST,
VALIDATE and password-safe commands. Their original failures expose the defect:
factory credentials or attempted identity regeneration, an actual signature/password response,
a restarted counter or an incorrectly successful attestation.

Compatibility is explicit. Empty/one-byte minPINLength policies and sparse
packed credential counters are supported older layouts, not generic corruption
errors. A short nonempty legacy OATH secret remains usable. A public F9
certificate can be repaired from its unchanged key; a damaged private key
cannot authorize another identity. PIV empty-reference VERIFY retains its
existing non-attempt behavior for an already authorized session; fresh SELECT
cannot turn that damaged record into a factory PIN.

These are bounded software controls. Raw CRC framing can discard a damaged
record and return an older copy or absence; it cannot distinguish a torn append
from later loss of the last usable copy. Absence then remains indistinguishable
from first provisioning through the current Storage interface. This is a
reachable integrity limitation, not an unreachable path and not closed by
readback. Damage that becomes another valid legacy/default layout has the same
information limit. Detecting those losses requires an independently justified
persistent authority/format decision. Readback also relies on a truthful fresh
read; correlated lying writes and reads, arbitrary wear/ECC faults, total media
loss and silicon execution are outside this matrix.

The trace controls validate logical record decoding, not a fabricated replay of
malformed applet commands. Snapshot read faults still collapse to nullable raw
observations and cannot establish their refinement; the committed healthy
recording contains no such boundary. The Store model retains its old/new append
assumption and pre-commit-refusal arm; command status, uncertain completion,
generation and inventory reconciliation are checked by concrete controls.
Its two arbitrary-subset co-refutation dispositions are scoped accordingly.

Native suites and both selected real-NOR Miri cases pass with seed 0 and strict
provenance. Mutation controls distinguish caught assertions from compilation
failures and timeouts: backend loops and PIV provisioning have additional
bounded, focused controls, and disabled trace code is tested with its feature.
The composed in-diff results are 44 caught/1 unviable for the backend, 49/10
for FIDO, 2/0 for PIV, 12/0 for OpenPGP and 3/4 for OATH: 110 caught and
15 unviable over 125 selected mutations. No selected survivor or timeout remains
unresolved. A further feature control catches deletion of the UV raw-byte arm;
these counts do not turn unviable builds or unrelated filtered controls into kills.
Both gates pass as composed runs. The `check-final`/`check-resumed` logs retain
the quality rows and their repairs; a complete separate host-doctest run covers
the packages whose unit-test prefixes were retained. The
`check-assurance-final`/`check-assurance-resumed` logs retain the assurance rows,
including the full script suite and the corrected provenance test repeated
through the same gate row. The freshly recorded full safety/liveness roster is
bound to `ed2635ba`; safety ran as two disjoint official shards. The
[published formal results](../../docs/formal.md) and `formal/runs.toml` own its counts and
provenance. `results.json` binds this bounded matrix to source and log hashes,
selected mutations and the signed commit/file ledger; `whole_plan_complete`
remains false.
Logs, the signed commit/file ledger and composed gate evidence are retained in
`target/storage-faults-20261009/`. MC/DC implementation, toolchain pins, capacity
limits, model actions and release/hardware operations are unchanged.


## Authenticated storage v2

The 2026-10-10 format change addresses the CRC-only limitation in the preceding
matrix. A complete authenticated directory distinguishes a deliberately absent
FID from a missing expected payload. Version, partition, epoch, generation,
length and the full payload are bound. Both counter banks carry authenticated
values; neither an erased header nor a damaged suffix proves a blank bank.
Loss of every usable expected copy produces a storage error rather than first
provisioning. Boot automatically initializes wholly blank storage or imports
readable legacy media after checking raw page layout. Existing v2 authority,
activation or an import manifest selects authenticated recovery instead; read
faults and incompatible page markers refuse before legacy map repair.

Migration freezes the legacy live set, verifies counter backups before
repurposing KVCNT, resumes a previously authenticated manifest and removes that
manifest before its temporary backups. Newer or ambiguous surviving progress
refuses re-import. A counter found only in the wrong legacy partition remains
absent according to the old routed-read contract. Import cannot retrospectively
prove that already readable legacy bytes were never damaged. Destruction of
every v2 witness and a coincidentally valid legacy layout remains
indistinguishable from an actual legacy store. No automatic importer can infer
the missing history from those bytes alone.

Automatic boot controls exercise fresh initialization, an upgrade with owner
keys and four maximum counters, every pre-mutation read refusal, damage to v2
headers, incompatible legacy pages, first program/erase cuts and second cuts
at the first and last recovery operation. Image upgrade assertions issue no
storage initialization or import commands.

The native controls drive the actual v2 backend, including program refusal,
dropped and partial writes, erase failures, readback, full-value damage,
authority disagreement, import backup exhaustion, interrupted GC and authority
rollover. Command interruption, interrupted recovery and a healthy second boot
retain whole old/new values and unrelated owners. Root rekey has program/erase
refusal, dropped/partial operations and a second recovery cut. These are bounded
software matrices, not every pair of physical interruption times or arbitrary
correlated damage. The full 1280-file logical budget, 4078-byte values and four
maximum counters remain exercised without lowering the applet capacities.

`authenticated_store` supplies a separate real-NOR v2 fuzz driver. Its oracle
retains acknowledged values after injected damage; it never adopts the damaged
medium as the next expected state. Seeded warm histories exercise GC and bank
rollover. The historical `power_cut` driver continues to exercise the CRC-only
fork and applet ordering and is not evidence of v2 lifecycle coverage.

The existing Store model remains an abstract append/cache contract. No new
TLA+ claim follows from these controls. MC/DC remains decision-only. Independent
freshness, physical endurance and device execution remain separate obligations:
replaying both authorities can restore old authenticated state, including just
both counter banks. Before OTP provisioning the serial-derived root detects
accidental damage but is public. The page-58 latch closes that arm only after
storage and applet migrations finish. The measured counter-write endurance
cost is recorded in [limitations](../../docs/limitations.md).

Hardware upgrade was exercised on an RP2350 A2, 4 MiB, secure boot disabled
(chip `170d3860ecf780fe`). The original SDK test program carried only E10
padding in the storage window. A legacy `0x0A8B` image provisioned known OATH,
resident FIDO, OpenPGP admin-PIN, device-key and counter fixtures. Upgrade to
`0x0A9D` refused its unused `0xEF` suffix; the bounded legacy-view correction
in `0x0A9E` reached ready storage without any INITV2 or IMPORTV2 command.
The OATH oracle, OpenPGP verifier, identical device public key and vendor
counter, and signatures under the original FIDO public key all passed, including
two warm restarts. The final shipping touch image retained ready storage and
the same readable fixtures.
This is one physical A2 upgrade; interruption matrices remain software evidence.
Logs and the original flash backup are retained in `target/store-hw-20261010/`.

Evidence is retained in `target/store-v2-20261010/`: native fault matrices,
Miri codec controls, selected in-diff mutations, seeded fuzzing, image execution,
frame inspection, gate logs and the signed local commit ledger. Each result is
scoped to its recorded source and workload; this format change does not close
the whole testing plan or establish hardware certification.

## Current declared-profile coverage, 2026-10-11

The [current audit](coverage-current.md) closes the reachable host statement,
function and condition-outcome review in all eighteen declared profiles on source
matching `eadea4e7e41f80d9101a8adeb015459c14dfb293`, including authenticated
storage v2. Its [finite catalogue](../../tests/coverage/coverage-profile-audit.toml) records every
residual with its
actual feature closure, source hashes, invariant or conditional assumption. The
raw percentages remain unchanged by exclusions; source-coordinate union and
LLVM's generic-instantiation maxima retain their separate meanings.

Seven additional strict-config, largeblob-ext and preview-sign API/parser cases
were found during profile review and tested before the final matrix. The full
storage suite, direct error/status helpers and negative oracle cases are included.
Every selected binary was freshly built and roster-checked; complete successful
executions are reused only by exact binary SHA256 in the common runtime. The
original default-only review and partial discovery snapshots do not establish
this current all-profile result.

Phase 2's MC/DC criterion remains decision-only and unimplemented. Embedded glue,
C/assembly, physical fault timing, interoperability, retained campaigns and actual
CI/release execution remain separate work; this item does not complete the whole
plan. Evidence is retained in `target/profile-coverage-20261010/audited-linux/`.

## Whole-core mutation-roster closure, 2026-10-12/14

The frozen weekly shards' 10 887 desired occurrences are dispositioned: the
fresh review (`target/mutation-shards-20261012/safe/fresh-survivor-review-20261013.json`)
reports zero pending misses and zero pending resource rows. Each module was
closed with exact host-profile runs (`aarch64-apple-darwin`): frame tests pin the
`rsk-ui` renderers, unit tests pin the crates' parsers, store decisions and
transports, and the occurrences that remain are reviewed identities or
unreachable arms in `scripts/mutants/mutants-accepted.txt`, one written reason per class.
The four resource-only rows are either re-killed by an assertion (`ctaphid.rs`'s
bounded continuation walk) or recorded as qualified resource kills with zero
assertion credit (`pin.rs`'s two non-terminating `*= 1` counters, detectable only
by the per-test timeout). Per-module kill evidence is retained under
`target/mutants/`; the per-module record is in [testing](testing-evidence.md).

Device C/assembly mutation execution and resource/timing equivalence remain
separate obligations. This closure is a host-profile weekly-shard result, not a
hardware or whole-release claim.

## Cross-applet capability gates and stateful fs_ops seeds, 2026-10-14

Phase 5's two targets that had no local seed generator now have one:
`cross_applet_sequences()` and `fs_ops_sequences()` in
`scripts/fuzz/external_corpus.py`. Eleven `cross_applet` seeds prepare the cached
capability mask with the target's own `SET_CAPS`, `refresh`, `reset_card` and
`factory_wipe` opcodes and replay both directions of its SELECT oracle — one
seed per gated applet (OpenPGP, OATH, OTP, PIV, FIDO2/U2F) that disables the
bit, refreshes and asserts `FILE_NOT_FOUND`, and its twin that restores the bit,
refreshes and asserts the same SELECT is served; one seed disables every gated
applet and runs the device-wide wipe, which must shed `EF_DEV_CONF` so the
applets are reachable again. Six `fs_ops` seeds build non-empty state before
exercising it: put then clamped read, put then delete, meta add / replace / find
/ delete, the exact `META_MAX` NoMemory boundary (four 255-byte values, the
fourth refused, then a delete makes room), reboot then read, and reboot after
the last meta entry goes.

Observed on this revision (`aarch64-apple-darwin`, default build): each
generated directory replays through its own target with `-runs=0` and exits 0
(`cross_applet`: 11 files, cov 2041; `fs_ops`: 6 files, cov 421), no artifacts
written; a 60-second live run seeded from each generated directory also exits 0
(`cross_applet` 121 294 executions, `fs_ops` 927 090). The capability-write
preparation is load-bearing: dropping the refresh op leaves the cached mask
unchanged, and a disable whose bit reaches the dispatcher reports a different
edge count than the enabled SELECT. No oracle fired; these are valid preparation
paths, not findings.

Neither target had a `fuzz/tests/fixtures/` replay, so this slice added none
under Miri. A follow-up does: `cross_applet.rs` and `fs_ops.rs` now expose their
bodies as `pub(crate) fn exercise(data: &[u8])` with the
`#[cfg(not(test))] fuzzing::fuzz_target!` tail `fido_session` already used, and
`fuzz/tests/fixtures/{cross_applet,fs_ops}.rs` hold these same 11 and 6 seeds
re-encoded by hand from `scripts/fuzz/external_corpus.py` (not imported from Python).
`miri_cross_applet_seeds` and `miri_fs_ops_seeds` in `fuzz/tests/miri.rs` then
drive each seed through the shipped target, so the refused/served SELECT pair,
the factory wipe, the clamped read, the `META_MAX` NoMemory boundary and the
reboot are checked under the UB interpreter.

Observed on this revision (`aarch64-apple-darwin`, default build, `MIRIFLAGS`
`-Zmiri-many-seeds=0..8`): both tests pass with no UB. `miri_cross_applet_seeds`
runs all 11 seeds (~130 s per seed process) and `miri_fs_ops_seeds` all 6
(~1.2 s), each `1 passed; 0 failed`; the Miri roster rises to 73 tests, over
`scripts/testing/miri-all.sh`'s 73 floor. The 63.20% union was **not** remeasured: it
comes from a long retained campaign, whereas this slice is a bounded replay plus
two 60-second runs, so Phase 5 stays open on its retained-campaign and union
criteria.

## Silent storage mutations, 2026-10-15

Phase 3's storage doubles gained the silent-write fault it names explicitly:
`Silent`, a medium whose `write`/`remove` REPORT `Ok` and apply nothing for one
armed fid, beside `Undead`'s budget-limited silent removes. Its observation end
`SilentMedium` arms the drop, counts the mutations it swallowed, and reads the
medium past `Fs`'s present cache — which a `put` marks present whether or not the
backend applied it, so no cache-level check can see a write that never landed.

`fs_fault_provider_tests.rs` drives the public store API over it. A
persist-then-read-back command — the shape of FIDO's `spend_and_verify_pin_hash`
and OATH's `spend_otp_retry` — must report its read-back's failure rather than
return `Ok` over a lost record, and the medium must still hold the value the
write never replaced; a first-write case confirms a reboot over the same medium
finds no record. A provider control covers the double's own contract: per-fid
arming, one-shot arming, the swallowed-mutation count, `live`/`value` reads, and
a swallowed tombstone. Positive control: disabling the fixture's read-back makes
both command tests fail (`left: Ok(())`, `right: Err(MemoryFatal)`), and
restoring it makes them pass.

This adds the write half of the silent-mutation family, and closes the tombstone
case it left open. `Fs::delete` marks the marker absent from its own present bit,
so the cache-satisfied `try_has_data` probe answered "gone" without asking the
medium, and `request_rescrub` re-armed the lap over a live `EF_HARDENED` — the
next boot then skipped and the superseded pre-OTP copy survived. `Fs::try_medium_has_data`
now reads the marker straight from `storage`, past `known_absent`, with
`Storage::last_error`'s discipline (a failed probe is `Err`, never `Ok(false)`),
and `request_rescrub` takes that answer: a silently dropped `remove(EF_HARDENED)`
returns `MemoryFatal` and latches `Fs::rescrub_refused`. A `Silent`-armed test
drives it, with a healthy re-arm and a plain `RamStorage` round trip as controls.
The repo-wide read-fault sweep then required OATH to say what a refused re-arm
means: `cmd_verify_otp_pin` was best-effort (skip the upgrade, still answer `OK`),
which "a read fault may only fail the command" forbids once the probe reads the
medium, so VERIFY now answers `MEMORY_FAILURE` and matches
`cmd_change_otp_pin`'s strict arm; the old verifier and the spent retry stay in
place, pinned by `refused_verify_rescrub_fails_the_verify_and_keeps_the_old_verifier`.
The phase remains open on longer retained campaigns and semantic record-loss
detection beyond the current CRC/legacy and authenticated formats.

## Torn storage writes, 2026-10-15

Phase 3's correlated residual — a medium that lies on read as well as write — is
modelled by one physical story rather than a drop glued to a separate read fault:
the torn write. `Torn` lands only a PREFIX of a write's bytes and reports `Ok`, so
a read of that fid answers the torn value — the new prefix over whatever the slot
held (`new[..k] ++ old[k..]`), or a plain prefix where it held nothing. The torn
value is a THIRD one no clean state ever held, where `Silent`'s dropped write
answers the old one, and where the slot was empty its LENGTH lies as well.
`TornMedium` arms the tear at a byte offset (`arm`/`arm_once`), counts the writes it
reached, and reads the medium past `Fs`'s present cache with `live`/`value`.

`fs_fault_provider_tests.rs` drives the same persist-then-read-back fixture over
it. A torn overwrite must be reported as the read-back's failure rather than `Ok`
over a record the medium never held, and a reboot over the same medium must expose
the torn bytes — present, but neither the old record nor the new one — so a
recovery or re-provision that requires old-or-new refuses instead of adopting the
lie. A provider control pins the double's own contract: per-fid and one-shot
arming, the tear count, a zero-length prefix, a tail kept from a longer record, and
a forwarded removal. Positive control: the disarmed leg inside each test confirms
the same fixture over a healthy medium, and temporarily disabling the tear makes
both command tests fail (`left: Ok(())`, `right: Err(MemoryFatal)`); restoring the
byte-identical source makes them pass.

This adds one correlated read+write story. It does not close the phase: longer
retained campaigns and semantic record-loss detection beyond the current CRC/legacy
and authenticated formats remain open, as do correlated-fault stories beyond the
torn write.

## Correlated storage faults and negative-space seeds, 2026-10-21

The silent-write medium now carries the read half of the correlation on the same
armed fid: `SilentMedium::fault_read` / `fault_read_once` refuse a `read`/`size`
and report it through `last_error`, and `read_faults()` counts what they refused.
One test arms the drop **and** the read fault for the same fid; the command's
write is reported applied and not applied, its read-back is refused, and the
command must still fail rather than answer as absence while the old value stays
on the medium. Both counters are asserted (`attempts == 1`,
`read_faults == 1`), so one half cannot hide the other; a provider control pins
the per-fid, one-shot arming and the `last_error` direction. Negative control:
forcing `last_error` to `false` makes the combination fail on
`left: Ok(None), right: Err(MemoryFatal)`.

The power-cut model now treats a read that loses power during `settle` as a
retry, not as a torn value: `settle` returns `false` before judging when the
device is dead. A new test cuts the command's write and then either the recovery
mount walk or the recovery settle read; it asserts **both** cuts fired
(`cuts == 2`), that the old value and the unrelated neighbour survive, and that
the device is alive afterwards. Negative control: deleting that guard makes the
test fail on `torn put: neither the old value nor the new one`.

The `power_cut` target gains deterministic seeds for the four drivers its
external corpus did not name: credentials (`0x90`, create / replace-at-73 /
replace-at-0), config (`0xA0`, arm / replace / clear / merge / legacy), PIV
(`0xB0`, first / recreate / repair / empty-with-damaged-public-key) and reset
(`0xF0`), each with no-cut, command-cut and recovery-cut budgets (big-endian
`u16`, `0xFFFF` = no cut); 53 files total. `authenticated_store` gains its first
external seeds: 10 files over the real v2 backend with little-endian command and
recovery budgets, owner and counter-bank fids, 64-byte and `MAX_VALUE_BYTES`
payloads, write and remove, warm overwrites and post-activation damage. Replay
through the shipped binaries: `power_cut` 820 runs, final cov 7 503, exit 0;
`authenticated_store` 12 runs, final cov 1 721, exit 0. No artifact was written.

The 30-minute `authenticated_store` campaign then wrote artifact
`crash-157076ee2e345e6deb1b27e9e22e48a50a4155ad` (5 bytes: command budget
`0x0104` = 260, recovery budget `0x0001` = 1, owner fid, 64-byte write). Its
first cut leaves both prepare deltas complete and stops 28 bytes into the
candidate payload's 64-byte value; its first recovery mount then stops after one
byte of `discard_reserved`'s deletion header. The next mount must program that
header a third time. The fuzz `Medium` declared `MultiwriteNorFlash` but was
constructed with `WriteCountCheck::Twice`, so the third program was refused as
`NotWritable`; `Main::recover_pending` maps the discard error to `MemoryFatal`,
making every later read of the owner and the acknowledged neighbour fail.
`SharedMock` and the board's `SharedFlash` both honour multiwrite, and the store
is bounded by `MultiwriteNorFlash`; this was a harness-fidelity defect, not a
production recovery defect. It is not witness loss either: both journals retain
a complete checkpoint and both prepare deltas, and the acknowledged state is the
old value. The target now uses `WriteCountCheck::Disabled`, as `kv_durability`
and the native `SharedMock` do; the mock still enforces that a program only
clears bits.

The native `FaultFlash` gained `Effect::Shutoff(n)`, a byte countdown across
program/erase calls that mirrors `MockFlashBase::bytes_until_shutoff`; its
provider control pins a prefix split across two calls. A regression reproduces
the artifact's shape from the events (the first cut's last program is the
candidate value, the recovery cut's first program is the item header eight bytes
earlier), then asserts the next mount returns the whole old value and the
neighbour. The fuzz workspace gets `fuzz/tests/authenticated_store_replay.rs`,
which runs the 5-byte artifact through the shipped `run`; it is
`cfg(not(miri))` because `run`'s `initialize_blank` costs about 54 minutes per
seed, so the weekly Miri roster does not grow. Artifact replay exits 0; after the
fix, a fresh 30-minute campaign over the accumulated corpus runs 17 700
executions at 9/s (+181 corpus units, final cov 2 312, peak RSS 413 MB) and
writes no new artifact; the original 5-byte crash input is kept as the
regression. Negative control: restoring `Twice` makes the replay test fail at
`authenticated_store.rs:148` with `called Result::unwrap() on an Err value:
MemoryFatal`; restoring the fixed source byte-identically makes it pass. The
full `rsk-store` crate runs 215 tests.

`cross_applet` now has a privileged OATH record lifecycle with its own oracle:
the target tracks the names whose PUT it acknowledged and removes them on an
acknowledged DELETE, then requires a CALCULATE that answers OK to name a live
credential. The deterministic seed
`rs-key-cross-applet-oath-put-calculate-delete` (97 bytes: SELECT OATH, then
PUT / CALCULATE / DELETE / CALCULATE through the raw-APDU selector `0x08`) is
mirrored in `fuzz/tests/fixtures/cross_applet.rs`; the Miri seed replay now
covers 12 seeds and passes (1 test, 144.93 s). Negative control: patching
`cmd_delete` to answer `9000` without removing the record makes the target fail
on `OATH CALCULATE served a credential no acknowledged PUT left live` (exit 77);
restoring the byte-identical source returns to exit 0. The two committed seed
lists replay cleanly through the rebuilt target.

These are bounded controls, not the retained campaigns: the 2026-10-21
30-minute-per-target runs are retained separately under `target/` with their
corpus counts and final stats. The 2026-11-04 section below adds the named
`fido_session` token, OATH access-code and v2 lifecycle oracles, their
deterministic seeds and two-hour retained campaigns. Legacy semantic-loss limits
and Miri replay of the new `authenticated_store` seeds remain outside both
slices (its `initialize_blank` cost is already documented in `miri.rs`).

## Token spend, OATH HMAC and v2 lifecycle campaigns, 2026-11-04

This slice implements the named Phase-5 remainders: FIDO pinUvAuthToken
spend/revocation, OATH SET CODE/VALIDATE with a real HMAC, authenticated-storage
v2 import/activation/rekey/compaction, and retained campaigns over those paths.
It adds no production code and does not close the whole phase: other stateful
targets, the open-ended retained campaign and MC/DC remain separate.

**FIDO token.** `fido_session` now routes inputs prefixed `TOK1` to a stateful
oracle in `fuzz/fuzz_targets/fido_session_token.rs`; every other input keeps the
existing raw/generated arms unchanged. The route performs a real clientPIN
handshake under protocols 1 and 2, decrypts the token the device issued, and
models the requested permissions, rpId binding and timers from its own inputs
and the replies. It never reads `FidoState.paut` for an expected result. Eleven
named-transition seed literals in `fuzz/tests/fixtures/fido_session.rs` cover:
makeCredential and getAssertion spend; the residual `largeBlobWrite` right; an
rp-bound token refusing another rp without spending; the 29 999/30 000 ms
inactivity boundary; the 600 000 ms absolute cap; `authenticatorReset`;
wrong-PIN revocation; a permission-subset reissue; and extra `cm`/`acfg`
permissions before the spend. A twelfth seed is the fuzzer-found
`TOK1\x03\xff\x02\x01` regression: a scoped token cannot use the rp-less
credentialManagement metadata refresh, so the inactivity probe must stay
unscoped. After a ceremony the model expects exactly `0x33` for a second
ceremony and the residual large-blob write to commit and read back.
`miri_fido_session` runs the spend, inactivity and reset transitions under the
interpreter; the other named seeds and the 12th regression are native replay,
because the full set costs roughly an hour under Miri.

**OATH access code.** `cross_applet` now has a `0xF7` scripted route that builds
real SET CODE and VALIDATE APDUs through the shipped dispatcher, parses the
challenge out of the actual SELECT reply, and computes every proof at run time.
`cross_applet_oath.rs` carries an independent FIPS SHA-1 plus HMAC-SHA1/256/512
(the SHA-256/512 arms are built directly on `sha2`); RFC 2202/4231 vectors and
RFC 3174 SHA-1 vectors pin it. The existing acknowledged PUT/DELETE/RENAME/
CALCULATE lifecycle and capability/factory-wipe checks are unchanged. Ten seeds
cover the three algorithms, wrong SET and VALIDATE proofs, a stale challenge,
malformed/truncated bodies, replacement, removal and the SELECT/card-reset
boundary. A successful protected CALCULATE is checked against the independent
RFC 4226 truncation, not just `9000`. The 22 `cross_applet` seeds replay through
`miri_cross_applet_seeds` and the external corpus row.

**Storage v2.** `authenticated_store` routes inputs prefixed `V2H1` to
`fuzz/fuzz_targets/authenticated_store_v2.rs`; the existing write/remove and
bound-counter contract is unchanged. The 18 histories drive the real `Managed`,
`Fs` and `RescueApplet` entry points over `MockFlashBase<40,4,1024>` with
`WriteCountCheck::Disabled` and real 1→0 program/erase semantics: legacy import
through boot and `administer_storage`, rescue `INITV2`/`IMPORTV2`, a cut after
the manifest and its recovery, manifest corruption, activation-witness repair,
PreOtp→OTP rekey and `close_pre_otp`, two or three independent rekey write
faults plus a recovery cut, compaction and cold mount, capacity exhaustion,
silent write plus refused read-back, a torn write, refused read/write/erase, a
command cut plus a second recovery cut, and corruption during rekey/compaction.
The acknowledged owner, neighbour, all four counters and the canonical
`RSKACT02|FORMAT|epoch` witness are held independently of the backend. Failed
updates accept only a whole old or whole new value; a read error is not proof of
rollback. Both arms of every composite history assert their own fire counter.
Two review findings were fixed in the v2 harness before the retained campaigns:
the torn arm asked for 16 bytes of an 8-byte item header and therefore
programmed it whole, and an unreadable recovered owner was scored as "old". The
arm now lands one 4-byte word and refuses a prefix that covers the whole program;
the recovery oracle panics on an unreadable owner and requires two cold mounts
to resolve the same value. The external-corpus gate tests now count the 10 OATH
SCRIPT and 18 `V2H1` families instead of failing on them.

The single-guard `Managed::boot` fallback removed in the first control is
refused as `Blocked`, not taken as a silent downgrade; a destructive multi-gate
downgrade is not claimed. Activation-witness loss is repaired from authenticated
authority by contract, not refused. The capacity row reaches `MemoryFatal` before
the 1,287-entry logical ceiling on the 32 KiB fuzz ring; it still checks the
acknowledged survivors, removal, compaction and a later admission. These limits
are recorded with the evidence, not hidden behind a pass.

**Retained campaigns.** The final source and binary hashes are retained under
`target/fuzz-completion-20261104/`. Each target ran two independent one-hour
campaigns with different libFuzzer seeds: one over the accumulated corpus and
one from the freshly generated deterministic seeds. The table records the
observed executions, coverage, corpus growth and peak RSS.

| Target | Run 1 | Run 2 |
|---|---|---|
| `fido_session` | one hour, accumulated corpus, seed 1 | one hour, fresh deterministic seeds, seed 2 |
| `cross_applet` | one hour, accumulated corpus, seed 1 | one hour, fresh deterministic seeds, seed 2 |
| `authenticated_store` | one hour, accumulated corpus, seed 1 | one hour, fresh deterministic seeds, seed 2 |

Exact execution counts, coverage, corpus growth and peak RSS are retained in
the artifact report; the tracked prose records the campaign design and scope.

The campaign matrix (scenario, production entry point, seed, oracle, negative
control and runner) is `target/fuzz-completion-20261104/matrix.md`; the controls'
failing assertions and the source/binary hashes are beside it. The existing
`scripts/check.sh` `fuzz targets alive` row builds every target and replays the
generated corpus, so these seeds are executed by the gate and not merely stored.

## Security-testing follow-up, 2026-11-05

DeepSeek's results are retained in the detached `rs-key-wt-testing` checkout,
based on `a25b5de2`, under `target/security-testing-20261105/`. Artifact paths
in this section are relative to that checkout. The test-util power-cut repair,
its tests, the independence review and its navigation entry were transferred
into the main checkout without changing the executable source. Documentation
retains the measured scope and remaining work. No firmware behaviour change or
`bcdDevice` bump is part of that diff.

### Retained stateful campaigns

The two priority targets left without two-hour campaigns after the 2026-11-04
slice now have them. Each target ran twice for 3601 seconds: an accumulated
corpus with libFuzzer seed 1, then freshly generated deterministic inputs with
seed 2. All four exit files contain 0, the artifact directories are empty, and
each binary's before/after SHA-256 matches.

| Target | Starting corpus | Executions | Final cov | Peak RSS |
|---|---|---:|---:|---:|
| `power_cut` | accumulated, seed 1 | 347359 | 9325 | 659 MB |
| `power_cut` | fresh 818 inputs, seed 2 | 531397 | 9285 | 504 MB |
| `fs_ops` | accumulated, seed 1 | 16381182 | 636 | 652 MB |
| `fs_ops` | fresh 6 inputs, seed 2 | 16911490 | 636 | 925 MB |

The logs, corpora, hashes and exit files are in `campaigns/`. The earlier
60-second smoke run is retained separately and is not the fresh-input campaign.
Together with the preceding token/OATH/v2 slice, this closes the finite
two-hour campaign queue for the five named targets. Further stateful-surface
coverage and the open-ended retained campaign remain separate work; execution
counts and libFuzzer `cov` are not a whole-core source-coverage percentage.

### Power-cut oracle repair

The worktree repairs a false-negative path in `PowerCutModel`: value and
metadata probes used infallible helpers that could collapse a backend read
error into absence, while `sweep` ignored key-walk completeness. It now uses
`try_read`/`try_meta_find` and refuses an incomplete walk while power is live.
An actual power cut still enters recovery and repeats the observation.

The retained `rsk-fs-tests-final.log` records 168 passing unit tests, including
24 power-cut tests. Removing the read-error or walk-completeness guard makes
its corresponding `should_panic` test fail because the expected panic does not
occur. These failures are recorded in `controls/`; they demonstrate the oracle
gap in the intended direction.

`mutants-rsk-fs-final.log` reports 17 caught mutations and two timeouts, with
no missed mutation. The timeout substitutions, `settle -> false` and
`sweep -> false`, are retained as nontermination observations, not semantic
kills. The repair and its tests are now present in this checkout.

### Independence review and compiler boundary

The [independence review](mcdc-independence.md) measures six decision groups: FIDO
token authorization, token expiry, PIV PIN/touch policy, OpenPGP DEK selection,
presence/CANCEL ownership and storage read-back. It records source hashes and
test witnesses and Supercov vectors. Real VERIFY/logout now supplies the
OpenPGP PW1/PW2 pairs with selected-FID assertions. Fresh tokens from real
clientPIN requests exercise getAssertion's permission and RP checks. The
FIDO UV check remains explicitly coupled with the revoked GA grant.

PIV's ALWAYS policy also couples `has_pin` with freshness at command boundaries;
only freshness has a separately observable pair there. Its guard-removal
controls preserve this distinction. Fs read-error guards distinguish confirmed
absence from actual failure, while the successful-value predicate is coupled
to the backend result contract. These qualifications retain the raw tool counts.

The named Boolean decisions now have tool witnesses, including the real Fs
read-error and complete-walk guards. The report distinguishes short-circuit
tool credit from independently observable security enforcement, retains
evaluated/skipped operands and allowing baselines, and names unsupported
macro/const and ARM scopes. It makes no whole-core percentage claim.

The subsequent [whole-library extension](mcdc-independence.md#whole-library-extension-2026-11-05)
measures eighteen isolated profiles and a final default: 4,819 tests passed,
five skipped, with 4,148/4,286 conditions witnessed (96.78%). It adds 85 tool
condition witnesses
over the first whole-library baseline, fixes partial CTAPHID reassembly across
USB reset (`0x0BDF`), and reviews all 138 raw residuals without crediting them
as pairs. The 79 frontend limitations retain a separate inventory and targeted
const/EC measurements. The ARM runtime pilot recovers vectors from an isolated
worker image; it is not whole-image MC/DC. Both full gates and the advisory
20-mutant in-diff run passed; later test changes have the affected host/Clippy
rows and final source-instrumented default run.

`mcdc-pilot.log` records `rustc 1.101.0-nightly` rejecting
`coverage-options=mcdc` with the accepted values `block | branch | condition`.
The separate condition-mode experiment does not measure independence. No
compiler pin was changed. Compiler-native MC/DC remains unavailable; the
selected host-source decisions are now measured by Supercov instead.

The subsequent [Floyd 0.2.9 pilot](mcdc-floyd-pilot.md) ran twenty calibration
cases and 22 existing tests across six RS-Key crates. It reproduced a false
independence result contradicted by raw LLVM counters, and could not recover
the six target decision groups. Its own 103 tests passed. The tool is rejected
for adoption; these runs do not discharge the independence or native MC/DC
criteria. The subsequent Supercov results, rather than Floyd, supply the
scoped measurements and command-path witnesses described above.

### Delivered-image results and remaining configurations

`image-suites.log` ends with `IMAGE SUITES PASSED`, and `image-suites.exit`
contains 0. The optimized no-touch image passed the hostile NS checks, RSA
event and authorized-fault recovery checks, basic/stack/operations/cuts image
scenarios and OTP-seal scenario.

The 2026-11-05 8 MiB unoptimized build fails at link: reviewed code-size/cache
placement assertions and the 8 KiB scratch-SRAM limit refuse the layout.
`unoptimized/build-opt0.log` contains the exact linker diagnostics. This
characterizes the current refusal; it does not satisfy phase 7's requirement
to execute an unoptimized image. That needs a separately reviewed layout and
resource budget, without weakening the optimized image's guards. The older
runtime panic remains evidence about its dated image only.

On 2026-11-06, the experiment was repeated at `60978542` with every target Rust
compilation at `opt-level=0`, including package overrides, and LTO disabled.
The verbose compiler commands were audited; prebuilt Rust runtime libraries
and the explicitly `-O2` device C/assembly remain separate. The production
layout refuses both crypto placement and main-SRAM overflow. Its failed link
map contains 98,230 bytes of P-521 multiplication/squaring for the 7,936-byte
scratch code region.

An isolated source copy uses a separate TrustZone linker layout for the
laboratory firmware: 8 MiB flash, 192 KiB of NS flash, large crypto routines in
Secure flash and P-521 carry addition in scratch. Its journal-digest callback
also moves to checked Secure flash; the low-level quad reader, flash routines
and memory helpers remain in RX SRAM. The retained source comparison identifies
only `firmware/trustzone/build.rs` and that callback's section annotation.
The 448/64 KiB S/NS main-RAM split, SAU/MPU code, NSC boundary, scratch bounds
and contiguous RAM initialization remain enforced. The production layout is
unchanged. This produces a partitioned ELF, but does not make its resource use
equivalent to the optimized image.

The initial full-zero ELF does not reach USB readiness. The unmodified emulator times
out; an isolated diagnostic copy of the same pinned CPU model identifies the
first out-of-SRAM stack witness at `0x1001c9d8`, in the store's
`StaticCell::init_with` monomorph. Its prologue reserves 320,632 bytes plus
a 16-byte register save, against the linked 101,632-byte Secure stack. MSP
reaches `0x1ffca578`. The exact ELF disassembly independently confirms the
frame size. The CPU model subsequently repeats zero-cycle fault handling, so
the timeout alone is not credited as a stack-overflow oracle. Optimizing only
the Secure firmware binary moves the failure to NS startup: SP reaches
`0x2006e920`, below the NS stack floor `0x20070000`, with STKOF set.
Optimizing both firmware binaries while leaving the library profiles at zero
also fails before readiness with NS SP `0x2006f628` and STKOF set. These mixed
profiles do not substitute for the full-zero criterion.

The freshly built optimized control passes the unchanged basic image suite:
native/image OATH and OpenPGP retry transcripts agree, the independent OATH
answer matches, hunted key/HMAC-pad patterns are absent and the planted SRAM
leak is detected and cleared. At that source state, no unoptimized scenario
passed. Local evidence is retained under
`secrets/sqlite-image-20261106/evidence/`, including compiler audits, layout
and diagnostic patches, distinct ELFs, register witnesses and control reports.

The subsequent `0x0BE0` changes construct the storage backend, filesystem and
USB buffers in their static owners, bind the key source before admission,
fill counter scan/results through caller-owned outputs, split SHA-256 helpers
and applet initialization frames, and share the wiped NS gateway reply buffer.
The full-zero laboratory image then reaches USB readiness and passes the
unchanged basic scenario: native/image OATH and OpenPGP retry transcripts,
the independent OATH answer and both residue controls. The image's OATH
Secure stack use is 38,188 bytes within its linked 129,664-byte stack; NS uses
11,952 bytes. Its import ELF also halts without starting stale NS transports or
writing flash. The shipped code-size budget is raised from 952 to 1024 KiB
with maintainer approval for the constant initializers. The code partition
and S/NS SRAM split remain unchanged.

The first command sweep also completes P-256/P-384/P-521/secp256k1/Ed25519
creation and signing before exposing ML-DSA vector-construction stack frames.
The CTAPHID dispatch now shares reply/call await sites, and the ML-DSA
expansion writes secret vectors and matrix output into their final fields.
Signing also reuses dead product/LowBits vectors. All 70 existing ML-DSA tests
pass. The `b35a0135aa3c…` image and current `a02770f4f308…` checked emulator
then pass the unchanged ML-DSA-87 stack scenario from a fresh store, with the
signature independently verified. Secure high-water marks are 121,344 bytes
for creation and 117,984 for signing, within 129,664 bytes; NS uses 23,712 of
31,912 bytes. The compiler audit covers 458 target invocations and 126 crate
names at zero optimization without LTO. Prebuilt Rust runtime and explicitly
optimized C/assembly remain separate.

The same image and emulator then pass all 46 original interrupted-write points.
Three independent groups retain every original assertion, byte-prefix and
acknowledgment control; 52 cases include six repeated controls. The measured
replacement programs 2,816 bytes. Every cut is recovered both in-process and
from its raw persisted snapshot. The combined point set is held to the exact
unmodified runner's roster; deleting program-byte point 63 makes that check
fail for the missing point. This discharges the laboratory interrupted-write
criterion, not physical NOR behavior. The full operation scenario remains
separate. Each new
multi-boot campaign uses a copied, hash-identified ELF and emulator: one early
campaign accidentally reused a mutable build path and is excluded. Evidence
for this continuation is in `secrets/sqlite-init-20261106/evidence/`.

The original full-zero operation run completes FIDO creation/signing for all
eight algorithms and the authorization/PIN refusal checks, then reaches the
1,200-second host watchdog during CTAP reset. Its observed Secure stack is
76,648 bytes and the emulator continues executing SHA-256 without a fault.
That is a host-time failure, not a passing full operation scenario. A local
follow-up uses a 3,600-second host watchdog while retaining the 120-second
firmware-clock bound, USB-gap assertions and all cryptographic/resource
oracles. It separates the original FIDO function from the remaining original
operation functions after completing the interrupted reset. The ordinary gate
and its default watchdog stay unchanged.

That follow-up completes all 44 FIDO labels. Reset takes 82.96 seconds on the
firmware clock and 1,435 seconds on the host, with USB keepalives retained.
The remaining domain then exposes a separate core1 overflow during PIV RSA-2048
generation: the measured use is 24,344 bytes in a 16,416-byte stack. A diagnostic
adapter stops at the first MSPLIM crossing inside software SHA-256 compression.
Eight-word expansion/round groups reduce that unoptimized compression frame
from 20,232 to 904 bytes, with 2,488-byte round-group frames. The unchanged
independent SHA/HMAC/HKDF tests pass; replacing either group or compression with
a no-op fails those tests. The new `dd6757da24fa…` image passes basic, import,
ML-DSA-87 stack and all 46 interrupted-write points again. PIV and OpenPGP
RSA-2048 generation, signing, core1 wind-down and residue checks also pass.
The current compiler audit covers 479 target invocations at zero optimization
without LTO. Earlier image results remain tied to their original hashes. The
full unoptimized operation claim for that image is refused by the wind-down
failures below; the [2026-11-07 follow-up](#unoptimized-rsa-wind-down-follow-up-2026-11-07)
records the cancellation repair and its separate image results.

The current image also passes all 44 FIDO labels and 24 backup/OTP labels.
Reset takes 83.75 seconds on the image clock and 1,564 seconds on the host;
USB keepalives and the unchanged 120-second image deadline hold. The ordinary
optimized `fbaa104c7c9a…` control passes the original basic, ML-DSA-87 stack
and whole-operation scenarios with the default 1,200-second host watchdog.
Its native/image rosters exactly match the original 110/119 labels. The
unoptimized PIV RSA-3072 case also passes generation, signing and cleanup.
OpenPGP RSA-3072 returns a key but fails the unchanged 30-second image-clock
core1 wind-down assertion. Its measured core1 stack use is 14,560 bytes within
16,416 bytes; that row is a timing failure, not a passing operation. Core1
checks STOP between candidates, and a candidate's library Lucas test has no
cancellation seam. The failed run does not capture its exact instruction at
the deadline, so that implementation constraint is not a measured diagnosis
of that particular tail. PIV RSA-4096 also returns a key and fails the same
30-second assertion, with the same 14,560-byte core1 maximum. Read-only
sampling observes STOP raised and BUSY retained for at least 36.41 image
seconds, with one unchanged candidate-attempt counter and no additional find.
That observation belongs to PIV RSA-4096, not the earlier OpenPGP failure.

A separate OpenPGP continuation reopens a copy of the persisted RSA-3072
store, verifies a signature from that key, then passes RSA-4096 generation,
core1 wind-down, signature verification and factor-residue checks. The
30-second wind-down assertion stays unchanged. A read-only snapshot during
the two RSA-4096 searches also checks all four active 2048-bit candidates
with OpenSSL; all are accepted as probable primes, with 11/9 positive and
negative oracle controls. These diagnostics and the separate cold boot do
not replace the original failed rows or establish their pre-reboot cleanup.
The persisted PIV RSA-4096 key also signs successfully after an independent
cold boot of a store copy. Its residue check and planted 256-byte factor
control pass. The two original timing failures remain red; the strict full
operation verifier refuses the pass claim at the incomplete PIV domain.

A separate device-backend slice executes two source mutants in rebuilt
partitioned images: omitting the C CRT recombination and setting the assembly
multiply accumulator's initial carry to one. Both fail the existing PIV
pairwise-consistency trial signature: a valid RSA-2048 import returns `6a80`
instead of `9000`, before persistence. The baseline, C compiled with `-O0`,
and restored images each pass RSA-2048/3072/4096 import, independent signature
verification and factor-residue checks. Restoring the sources reproduces the
baseline ELF byte for byte. Seven linked assembly functions have identical
instruction bytes between the C `-O2` and `-O0` controls; the C CRT function
changes from 328 to 476 bytes. Maximum measured core0 stack use across these
six operations is 17,544 and 17,520 bytes respectively. Rust remains optimized
in this separate slice, and core1 stays idle. The C `-O0` image leaves
122,816 bytes for the Secure stack, 64 bytes below the existing 120 KiB floor.
The actual `check.sh` stack row rejects it; baseline and restoration pass.
No floor changes, and this control is not an accepted shipping profile.
These are two targeted mutation
controls and a C optimization comparison, not an exhaustive C/assembly roster,
a combined all-language unoptimized run, or a timing-equivalence result.
The patches, image hashes and raw refusals are in `casm-slice-summary.json`
and its retained case directories.

The optimized follow-up also repeats the boundary scenarios on current
sources. Both hostile NS matrices refuse all 166 protected addresses, with
their own RAM positive controls; the direct USB-controller and DMA probes,
gateway checks and authorized-fault/cold-recovery sequence pass. The RSA
private-operation barrier passes ABORT, USB reset and disconnect, including
independently verified subsequent signatures. All 19 OTP-sealing scenarios
pass on `fbaa104c7c9a…`, including torn roots, replay refusal and interrupted
migration. These writes affect emulator-owned flash/OTP files only. The
TrustZone probes use newly built disposable images, and the RSA barrier is
the original runner's temporary source instrumentation. Their results are
retained separately from the unoptimized campaigns.

Verification uses the main gate's prefix, its resumed tail after rebinding
constant-time symbols, and final affected lint/test rows. The tail ends with
`ALL CHECKS PASSED`; this is a composed verdict. All 420 store tests, 70 ML-DSA
tests and 141 USB tests pass. The final host suite passes 4,883 tests with five
ignored. The current in-diff roster has 148 mutants: 133 are caught, 14 do not
compile, and one is the equivalent SHA-256 majority
formula with OR changed to XOR under the existing mask. Two initially missed
erase-width boundaries now have regression cases and are caught on rerun.
A separate pure guard-removal control fails the refusal assertion, while an
over-strict guard fails the valid maximum; both restore green. The raw mutation
runner's exit 2 is retained for the equivalent mutant. The final SHA-256 pass
rechecks four mutants; previously caught or unviable unchanged mutants are
composed with that result rather than rerun.

A late compatibility check finds that the constant backend overflows the
documented `FLASH_SIZE=2M KVMAIN=896K` code region. Boards with at most 2 MiB
flash now construct that backend at runtime. The ordinary image is 950 KiB;
both storage partitions retain their offsets and capacities. The final no-touch
image passes the basic and ML-DSA-87 stack scenarios. The existing `check.sh`
matrix now builds this profile and checks its stack floors and partition fence.
Removing the small-flash selector makes that actual build row fail at the
Secure linker bound; restoring it makes all three rows pass.

The subsequent ordinary `b1c28371b8ea…` and full-zero `54e091e43be7…` images
have the same load addresses, bounds and loaded bytes as the earlier campaign
images except for source-line fields in panic locations. The comparison includes
every load segment and the appended partition table. A changed executable byte
is refused even after updating its manifest hash. These controls are retained in
`large-flash-equivalence.json` and `small-flash-gate-control.json`. The new
large-image basic scenarios pass; the earlier campaign hashes remain explicit.

An earlier 16 MiB `display,no-touch` image boots and passes image `getInfo`.
Its makeCredential attempt returns `0x2d` while waiting for on-panel presence.
The current 16 MiB display build compiles and its retained Secure ELF has
119,328 stack bytes against the unchanged 116 KiB floor. That build/stack
result does not repeat the earlier image ceremonies.
That run stopped before the image could drive the panel. The display image
follow-up used an ordinary 16 MiB Waveshare ELF (`bcdDevice 0x0BE1`) with local
models for the ST7789, CST328 and wake button. It exercised registration
approval and refusal, CTAPHID cancellation, sign-in holds and stale contacts,
device PIN, FIDO built-in UV, and OpenPGP/PIV CCID Secure VERIFY. The runner
read the shuffled digits from captured frames and retained the USB replies,
sampled stack bounds and planted-PIN residue controls.

The initial image runs used a local fix for narrow PIO TX FIFO writes in picoem.
The repeat used [picoem at `315bc027`](https://github.com/TheMaxMur/picoem/commit/315bc027318c60bb2dad335c7bce6cd9b15b6afe),
a locked Cargo build and a freshly built 16 MiB display ELF. All seven headless
scenario groups passed, including timeout, slide and lift, and cancellation on
another channel.
The SDL window path was also exercised on the same ELF with synthetic events
queued in SDL2 using its dummy video driver. Mouse clicks denied and approved
registration, CTAPHID CANCEL ended the prompt, and a short mouse hold left
sign-in pending until a fresh hold produced a verifiable signature. The local
PIN flow used the shuffled keypad. It rejected mismatched confirmation and
an incorrect unlock PIN, retained the retry count across reboot, and unlocked
with the correct PIN. Space blanked and woke the panel. An SDL quit event
exited cleanly. Desktop mouse input, panel electrical timing and touch
calibration remain unverified.

### Physical board scope

The hardware logs identify an RP2350 A2 QFN60, ROM `312e22fa`, 4096 KiB flash,
serial `rs-key-0001`, without a display panel. Selected FIDO/U2F, CCID,
OpenPGP/PIV RSA and EC, OATH/OTP, ML-DSA-44/65/87, reset, soft-lock and
seed-backup suites passed on that setup. The first makeCredential attempt
failed; the recorded retry after reset passed. The physical TrustZone
diagnostic also passed its selected witnesses.

`hw/55_stack_residue.log` finds the OATH HMAC residue with the dead-stack sweep
stopped and none of the hunted patterns with it running. The SRAM control in
`hw/54_sram_control.log` settles platform clearing across BOOTSEL using both
an all-zero dump and a successful SRAM write/read probe. That control does not
prove the firmware's scrub.

Secure-boot provisioning logs record a lab key in slot 0, both debug-disable
flags, enforcement and locked key/flag pages. The unsigned-image attempt
records secure boot enabled, neither debug interface enabled, no booted
application partition and no FIDO response. The run report says the signed
image was restored afterwards; this entry does not promote that statement into
a separately captured signed-recovery or cold-power debug-denial result.

Some summaries say no flash/signing/OTP operations occurred, but their own
provisioning logs record those operations. Those summaries do not describe
the board's final state. The signing key must be preserved outside disposable
build output before the worktree or its artifacts are cleaned up.

The replug helper uses `rsk reboot bootsel` plus `picotool reboot`, not a
physical supply interruption. These runs do not settle cold-power or
flash-tear obligations. `29_reset_power_cut.py` was not run because it needs
a physical power-cut fixture. Display hardware, page-58 read denial, cold-power
debug denial and other unmeasured platform conditions remain open. No
platform-registry discharge is inferred from a generic suite pass.

### Verification and integration boundary

`check-final3.exit` and `assurance-final3.exit` both contain 0. Their logs end
with `ALL CHECKS PASSED` and `ALL ASSURANCE CHECKS PASSED`; the latter reports
2729 passing tests. The final documentation check reports zero link errors.
These are results for the testing worktree, which excludes this checkout's
pre-existing PIV-history edits.

The initial transfer did not repeat checks. The subsequent scoped independence
review, source reconciliation and fresh full gates in the main checkout are
recorded in the [MC/DC verification](mcdc-independence.md#verification).
Remaining work includes display-image ceremonies, device C/assembly mutation
and resource/timing evidence, physical
measurements beyond the recorded setup, and actual CI/release execution on the
selected revision. The existing phase completion criteria still apply.

## Host-tool workspaces, 2026-10-15

Phase 6's fourth paragraph asks `tools/emu`, `tools/tui` and the Python CLI to be
measured in their own workspaces — invalid arguments, transport failure,
cancellation and machine-readable output — and says explicitly that these reports
must not be folded into the firmware core percentage. None of the three is a
member of the `crates/` workspace the core totals above describe: `tools/tui` and
`tools/emu` are detached Cargo workspaces with their own manifests and locks, and
the CLI is the `rsk` Python package.

The gap was process-level. `tools/emu`'s hand-written argument parser had no test
at all: every refusal calls `die`, which is `std::process::exit(2)`, so nothing
in-process can observe the exit code, the stderr line or the absence of a panic —
and the same was true of `tools/tui`'s `--selftest` refusals, whose decision was
unit-tested but whose exit and stderr were not. Both tools now carry an
integration test (`tools/emu/tests/cli.rs`, 12 cases; `tools/tui/tests/cli.rs`, 5)
that runs the built binary. `tools/emu`: an unknown argument, a non-numeric or
out-of-range port, a non-hex seed, a serial of the wrong length, a non-numeric
byte count, a zero auto-touch delay, both transports disabled, `--rom`/
`--inspect-port` without `--image`, a `--taps-port` without `--display`, an
unreadable tap script, and a port already held — each exit 2 with a `rsk-emu:`
line on stderr and no panic. The bind case holds a loopback port in the test
first, so it fails deterministically without a second process, and `-h` exits 0
with the usage on stdout. `tools/tui`: `-h`, both `--selftest` refusals at the
exit/stderr boundary, and the `--json` stream, parsed by `serde_json` (a
test-only dev-dependency, already in the workspace lock) as one object with the
documented fields, with `--once` as the control that the demo banner reaches the
human path and not the JSON one.

For `tools/rsk`, transport failure was already driven (`test_common.py`'s
no-device and two-device refusals, `test_ccid_select.py`'s reader selection);
cancellation has no host surface for the CLI (its only interruptible step is the
typed `confirm`, already tested). The gaps were invalid arguments and the two
machine-readable streams. `test_cli_contract.py` (7 cases) drives the real
`main()`: an unknown group, an unknown flag, a missing subcommand and no group at
all each exit 2 with `usage:` on stderr; `--version` prints the package version;
`status --json` is one object and nothing else; and `inventory list --json` is
pure JSON lines, with the human `note:` several-keys line printed on the non-JSON
path as the positive control that the assertion is about the branch and not an
absent note.

Totals and the separation from the core percentage are recorded in
[testing.md](testing-evidence.md#host-tools). What stays open is the same for all three:
device interoperability (a physical key on the far side of the transports, which
no host test exercises) and display-image execution (the trusted panel rendered
and driven for real, `tools/emu --image`'s own scope). Cancellation is measured
where each tool has it — `tools/emu`'s cross-transport cancel
(`signals_tests.rs`) and `tools/tui`'s Ctrl-C (`input_tests.rs`) — and is not
claimed for the CLI.

## Unoptimized RSA wind-down follow-up, 2026-11-07

Build `0x0BE1` adds cancellation boundaries to the extra-strong Lucas test.
Core1 reads its existing STOP flag during parameter selection and sequence
evaluation, then drops its temporary bignums through `Secret`. The recurrence
and acceptance checks follow num-bigint-dig 0.8.6. The local copy lets a
completed key interrupt the remaining candidate without changing dependencies.

The host regression first kept the original uncancellable routine behind the
new API. Its exact-prime control passed; cancellation failed specifically with
`cancelled Lucas search exported a prime at poll 2`. The final 103 RSA tests
cover the prime transport, cancellation at every progress boundary of selected
primes, full-width inputs, squares and the distinct pseudoprime halves.
Both full gates passed; assurance pytest reported 2729 passing tests.

A fresh run of the old `dd6757da24fa` image also reproduced the original
OpenPGP RSA-3072 refusal: the key returned, BUSY remained set, and the unchanged
30-second image-clock wind-down assertion failed. Core1 used 14,560 of its
16,416 linked stack bytes; this failure did not cross the stack bound.

The native mutation run tested 90 changes: 83 caught, one timeout and six
survivors. The timeout changes `p += 1` to `p *= 1`, preventing parameter-search
progress. Test-only observations catch omitted modular reductions through the
canonical-residue bound, including cases whose final answer stays unchanged.
They are absent from all twelve load segments and nineteen allocated sections
of the laboratory image, checked byte-for-byte after rebuilding.
The container command could not reach the stopped Docker daemon; the native
replacement does not exercise the container's memory envelope.

| Surviving mutations | Count | Disposition |
|---|---|---|
| Final parameter-cap comparisons | 2 | The boundary requiring parameter 10000 has no fixture. It remains an explicit coverage gap; the original cutoff is retained. |
| Earlier square screening; swapping equal operands | 2 | The primality verdict is unchanged. Earlier screening changes computation cost; the original schedule is retained. |
| Additional final doubling positions | 2 | A zero at an added position contradicts the exact valuation of n+1 under Q=1 and Jacobi(D,n)=-1. The original loop bound is retained. |

The full optimized operation control passed all 110 native and 119 image labels
with the original host, image-clock, USB-gap, stack and residue assertions.
Its slowest recorded core1 wind-down was 205,693,367 ns. The Rust-O0 laboratory
profile retains the earlier 8 MiB map, unchanged S/NS RAM bounds, production
C/assembly options and prebuilt runtime qualification. Four fresh stores use
the recorded 3600-second host CTAP profile; the 120-second image deadline,
500 ms USB gap and 30-second core1 wind-down limit remain unchanged.

All four unoptimized domains passed: FIDO 44, backup/OTP 24, PIV 21 and
OpenPGP 30 labels. Their disjoint union exactly matches the original 119-label
image roster. Each report names the same `8404559124ad` image and unchanged
runner sources. The strict report check also verifies the original image-clock,
USB-gap, raw stack, core1 search and factor-residue assertions.
FIDO reset took 83,332,997,580 ns on the image clock and 1569.245 host seconds.
Both applets passed RSA-2048/3072/4096 generation, signing and cleanup,
including the two original failure sizes. Recorded post-reply core1 wind-downs range from 15,413 to
23,133 ns. Whole-sweep stack maxima are 121,344 Secure core0, 14,648 core1 and
23,808 NS bytes, all within their linked bounds; core1 has 16,416 linked bytes.

The same verifier CLI refuses copied reports with a missing RSA-4096 label,
wind-down beyond 30 seconds, a relaxed recorded deadline or a late domain
failure despite complete operation labels. Restoring each control passes.
This closes the finite unoptimized operation roster under the declared
four-store/3600-second host profile. The optimized control passed the original
default whole-run profile separately. The original failed runs remain retained.

Local reports, loaded-image comparisons and mutation dispositions are under
`secrets/core1-cancel-20261107/`. Earlier MC/DC reports retain their original
source identities; the new Lucas conditions require their own measurements.

## 2026-11-29: private audit follow-up from C2

The working tree based on `5c51380a` addresses the remaining numbered findings
from the 2026-11-28/29 private report, after the RSA C1 fix. Firmware behavior
uses bcdDevice `0x0BF4`; the export clients are `rsk` 0.3.56 and `rsk-tui` 0.3.24.

C2 uses RFC 6979's leftmost 521 message bits for both deterministic nonce
selection and the P-521 ECDSA equation. Point coordinates retain their integer
conversion. The previous boundary test reproduced a signature that failed
verification for that message conversion; the corrected tests cover the
signature equation and OpenPGP signing, authentication and MSE-selected keys.
Normal SHA-512 signatures retain their bytes. Empty P-521 and Brainpool ECDSA messages now fail before nonce generation;
P-256, P-384 and secp256k1 retain their existing empty-input behavior.

C3 independently requires the device PIN after a clientPIN token, including
seed export. H2 refuses every non-ES256/P-256 CTAP2 box through U2F. H3 preserves
a live MSE slot on another handshake, requires every export to name its MSE
public key, and includes that key in the export token MAC. Tests also consume
and replace the slot before replaying an owner's authorization, with and
without a clientPIN. The old authorization is refused; a matching request
still decrypts under its intended recipient key. H4 signals each successful
panel PIN, PUK, unblock or management-key update and revokes the CCID PIV
session before its next command. The software display emulator forwards the
same PIV notification through its panel/worker link.

M1 installs two `0xFEF5EDA5` Secure stack seal words before entering Non-secure
code, with the unused Secure PSP pointing at that same seal. The combined ELF
was inspected for stack reset, both pushes and the PSP write. The supplied
report's hostile function-return payload was not available locally, and the
current emulator's function-return coverage is insufficient to claim a runtime
reproduction. No board run was performed. M2 corrects the FIDO/SSH guides for
`up:false`. M3 routes legacy LOCK58 through the checked access-lock-then-latch
path, after a fresh scrub, and handles partial-burn restart or quarantine.
Host tests cover the shared sealing state machine and a refused fresh scrub.

Lower-priority changes retain current-request cancellation before a presence
wait, refresh OTP capability before an idle button ticket, charge otherwise
valid short old-PIN guesses as failed OpenPGP attempts, honor forced PIN change
before built-in UV, and use the six access-code bytes in an OTP-HID SWAP frame.
The OATH guide distinguishes touch from authorization by an existing access
code. The audit journal's finite detail window is documented; eviction still
folds the old entries into its epoch.

The modified cancellation Kani harness verified successfully. The faithful
`BugNoDropStaleCancelAtEntry` patch now removes the shared dispatch-scope clear.
It first survived because the test had already entered and exited a wait.
A new command-without-wait case kills it at the assertion that a new dispatch
must have no stale cancellation; the actual failing assertion was inspected.

Additional isolated changes were tested against the final regression cases:

| Change | Observed failure |
|---|---|
| Remove the dispatch-scope cancel clear | A new dispatch still reports the previous command's cancel. |
| Remove the registration loop's early cancel check | Registration returns `Confirmed` instead of `Cancelled`. |
| Replace the U2F algorithm/curve `||` with `&&` | An ES256 box with another curve reaches check-only acceptance instead of `WRONG_DATA`. |
| Omit the MSE public key from the export MAC | A legacy MAC exports 64 response bytes instead of returning `PinAuthInvalid`. |
| Reduce the export MAC buffer by four bytes | The maximum-size parameter request panics while appending the handshake. |
| Remove the empty P-521/Brainpool input guard | RFC 6979's nonempty-input assertion panics. |
| Make the absent PIV-change hook report an event | The host default-hook test observes a spurious PIV change. |

The vendor authorization cases also passed with `strong-pin`, using the shared
profile-compatible test PINs. The documentation build and link check passed.

The in-diff container run tested 90 mutations: 60 caught, 24 unviable, six
survivors and no timeouts. The three functional survivors were the default PIV
hook, the U2F single-field mismatch and the four-byte buffer reduction above;
each was then caught by its added regression case in an isolated rerun.
The other three enlarge the MAC buffer from 2299 bytes to 2329, 4497 or 143034
bytes. They preserve the accepted bytes and MAC, while increasing stack use;
host functional tests do not measure that firmware resource cost. The original
2299-byte allocation remains. Unviable mutations failed compilation for missing
types or `Default` implementations, or constant underflow; they are not kills.
The container used a separate name because the runner's standard name was
already occupied; its memory, CPU, process and capability limits were retained.

The image backup runner now supplies the original MSE public key for both open
and sealed export controls. Its sixteen backup operations passed on fresh
native and RP2350 image stores. The image `854f730cbbd6` retained the original
time, USB-gap, stack and secret-residue assertions, including the planted-leak
control. This is normal image execution, not the missing hostile-return M1 test.

Interop scenario revision 4 carries the public key in every valid export and
its token MAC. Refused handshakes retain the original decryptable channel;
explicit malformed LOAD consumers retire it. The oracle covers malformed key-5
types, missing or different recipient references, legacy MACs and an old MAC
replayed after replacing the slot. Independent peers that accept those defects
fail with successful export where `14` or `33` was required. Device-PIN attempt
guards remain active when a host PIN exists. A fresh native emulator passed
115 real oracle cases; two MAC-only cases were inapplicable before PIN setup.

H1 remains open by maintainer choice: retain legacy migration and describe the
raw-flash downgrade, including loss of PIN and export-finalization records.
The missing crate-root parser lint block in `rsk-openpgp` remains a separate
Low item; this patch does not claim that crate has been fully converted to
checked indexing. The absent PIV retry record scenario follows from open H1.

## 2026-11-29: OpenPGP parser bounds and audit retention

Build `0x0BF5` enables the OpenPGP crate-root denials for unchecked indexing,
unwrap, expect, panic and truncating casts. Dynamic accesses now use checked
bounds and the operation's status-word failures. Test-module allowances and
private cardholder lengths retain their stated fixture or constructor bounds.
Key records, legacy readers and audit export encodings remain compatible.

Silent assertions, don't-enforce U2F authentication and config writes reuse
their newest matching live journal entry across interleaving and reboots.
Coalescing does not advance the window or open a new boot entry; the next
new host entry still opens its cycle. Timestamps and first-occurrence details
stay fixed, and repeat counters saturate. This protects retained details from
these silent floods; the finite ring still evicts details for new events.

The reboot regression, with its tests applied to the preceding production
code, fails because the window start advances to 140 instead of staying at 0.
The converted tree passed 1194 FIDO and 492 OpenPGP host tests, with one slow
test ignored in each crate. The same regression also exercises interleaving
all three silent event classes after reopening the stored medium.

The host-Clippy row from `check.sh` was exercised in an isolated checkout,
with other rows skipped. These controls are absent from production:

| Control | Observed result from the gate row |
|---|---|
| Inject unchecked `input[0]` into a production OpenPGP function | Fails with `indexing may panic` at the crate-root deny. |
| Remove that deny, keeping the same injected function | Passes, demonstrating that the new denial rejects the access. |

Two registered co-refutation patches were re-derived after the checked-access
conversion. Removing the PIN retry decrement fails 24 tests, including the
wrong resetting-code assertion: the budget stays `[5, 4, 7]` where `[5, 3, 7]`
is required. Restoring PW1's signature status after a refused change fails
`change_pin_wrong_old_drops_only_the_addressed_access_status`: the observed
latches are `[true, true, true]` instead of `[false, true, true]`. Both patches
compile and fail in the defect's permissive direction.

The first container run tested 298 in-diff mutations: 226 caught, 59 unviable,
13 survivors and no timeouts. The cognitive-complexity row then refused two
OpenPGP functions. Removing redundant empty-response guards and expressing the
UIF length/flag check as a slice pattern restored the unchanged ceiling of 35.
The six mutations on these final edits were rerun: four caught, two unviable,
no survivors or timeouts. Disabling the UIF format check also makes the existing
APDU test accept flag `03` with `9000` where `6A80` is required; restoring it passes.

The final roster has 280 variants. Their source spans, columns, operators and
replacements were matched against the retained first-run patches and the final
rerun: 214 caught, 59 unviable and seven equivalent survivors. This is composed
mutation coverage, not a second full 280-case run. Unviable patches fail on
missing types or implementations, invalid constructors or let chains, or const
layout assertions and arithmetic overflow; they are not runtime test kills.

The final surviving variants have the following dispositions:

| Site and variants | Why the observed behavior is unchanged |
|---|---|
| `read_info` fingerprint guard: `n > 0` to `n >= 0` | `take(0).any(...)` is false, so an empty record still has no fingerprint. |
| `read_field` guard: `n > 0` to `true` or `n >= 0` | Taking zero source bytes copies nothing and returns length 0 in both arms. |
| `inc_sig_count`: either byte-assembly OR to XOR | The three shifted `u8` fields occupy disjoint bit ranges, so OR and XOR agree. |
| `verify`: retry-index `<` stored length to `<=` | At equality the retry byte was not copied into the zero-initialized buffer. Reading that byte still reports the same zero budget. |
| `sweep`: batch-index `<` array length to `<=` | The checked `get_mut` still refuses index equal to the length, so no out-of-bounds slot is admitted. |

The full `check-assurance.sh` passed: 2729 assurance tests, zero failures.
Citation and 11C measurements were rechecked after the final simplification.
The main gate has a composed green verdict: its full final-source run passed
through SPDX, then required fourteen delete-site line numbers to be refreshed.
Resuming at `delete-caller dispositions` passed that row, 1241 gate-script
tests, 491 CLI tests, 1343 interop tests and gitleaks. The two interop skips
are configured-PIN defects in the PIN-setup matrix, where they are inapplicable.
Production code was unchanged between the main-gate segments. Documentation
build and link checking passed separately.
