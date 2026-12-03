<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# `formal/` — a TLA+ model of RS-Key's security state

## What this is, and what it is not

`RSKeySecurityState.tla` models **one thing**: the authenticator's *security
state machine* — PIN retries, the pinUvAuthToken and its permissions, rpId
binding, which transport owns the touch, which channel owns a stateful walk,
the reset window, the clientPIN soft lock, the persistent gate records
(`EF_PIN`, `EF_ALWAYS_UV`, `EF_PAUTHTOKEN`, `EF_BACKUP_SEALED`), and the
position at which power is lost inside a multi-write flash sequence. It models **none** of: CTAP 2.3 as a
protocol, CBOR or APDU encoding, the applets (PIV, OpenPGP, OATH, OTP),
cryptography, the flash layout, USB, or timing. A green TLC run says the six
named invariants hold **in this model, at these constant sizes** — it is
evidence about the state machine's shape, not a proof about the firmware
binary. Kani remains the tool that proves things about the actual Rust; this
model exists because Kani proves `∀x ∈ D_bounded : P(x)` over *one call*, and
RS-Key's dangerous defects have overwhelmingly lived in *sequences* of states.

**RS-Key is not formally verified.** The claim these two layers actually support
— what Kani proves and up to what bound, what a green TLC run does and does not
mean — is written out in
[`docs/testing.md` → "Formal claims"](../docs/testing.md), which is the
published copy and the one to quote. Do not paraphrase it upward from here.

The sentence that governs everything below: **a green TLC run is a result about
`RSKeySecurityState.tla`, not about the firmware binary**, and the model's
fidelity to the code is maintained by hand. The review that produced this
revision found a fidelity gap that had been holding the green run up (see
"Abstractions"), which is what that sentence is for.

## Running it

`tlaplus` is in the dev shell, which exports `TLA2TOOLS_JAR`; run everything
through `nix develop`. It used to be out of the flake, with the jar realized by
hand and named by a `/nix/store` path in `run-tlc.sh` — correct on one machine,
unreadable everywhere else, and the reason no workflow could run any of this.
The 208 MB people quote is the *closure*: the tool is 2.2 MB and the rest is the
JDK it wraps, which is the point — `java` used to come from the host PATH, so
the prover's runtime differed per contributor. The pinned jar is byte-identical
to the hand-realized one (sha256 `936a2620…`), so `floors.txt` still describes
the TLC that measured it.

```console
$ nix develop
$ ./gen-configs.sh            # regenerate every .cfg
$ ./run-tlc.sh safety         # the CI tier: model + mutants + floors
$ ./run-tlc.sh liveness       # the temporal properties — needs a 12g heap
$ ./run-tlc.sh all            # both, sequentially
$ ./run-tlc.sh Shipped.cfg    # one configuration; log lands in out/
$ python3 tla-lint.py         # the two source traps, standalone
```

The tiers are drawn by heap, not by taste, and their membership lives in
`run-tlc.sh` and nowhere else. `deep-checks.yml`'s weekly `formal` row runs
`safety`; `liveness` is not in CI because `Liveness.cfg` needs the 12g
`floors.txt` gives it, and that workflow's `kani` `heavy` runner has already
died twice under a harness that peaks at 19.9 GiB. The row also fires on any push touching
`formal/`, so a change to the model is checked at once rather than up to a week
later.

`run-tlc.sh` runs `tla-lint.py` first and refuses (exit 2) if it fails, and
checks every row against `floors.txt` — the verdict each configuration must
produce and, for the exhaustive ones, the minimum distinct-state count and the
heap it needs. A row that does not match exits 1. "What now catches a run nobody
watched" below is why both exist and how each was mutation-tested.

`run-tlc.sh` caps TLC at 2 workers on purpose — this tree is worked on by
several agents at once and a run that starves them is worse than a slow one.

That same crowding is why each log is truncated at open and then **appended** to,
and why `TLC_OUT` exists: two writers on one path give the second's truncation a
stale offset to strand the first at, and the gap between them is NUL. Measured —
1550 of them at offset 153, which read a finished 48.7 M-state GREEN as
`VACUOUS`, the second writer being `scripts/test_run_tlc.py` driving this script
against a fake `java`. It writes into its own `TLC_OUT` now, `O_APPEND` has no
offset to go stale, and `grep -a` on every read of the log is the backstop under
both. So a merge-gate run and a TLC run may share a tree.

## The six invariants → the Rust that owns each

The names are load-bearing. The same property name carries each available
evidence edge through Rust, Kani, stateful fuzz and device tests. The graph is
derived in "Traceability" below rather than inferred from this ownership table.
Phase 6 is the first vertical slice with all of those owners:
`ResetNeverWeakensSurvivingState` and its clauses now have bounded Kani,
power-cut fuzz and a real-power HIL harness. The HIL column records an owned
test, not a claim that a current board run passed.

Paths are relative to the repository root, because three of these basenames
match more than one file in the tree.

| Invariant | What it asserts here | The Rust construct that owns it |
|---|---|---|
| `NoAuthorizationBypass` | No protected operation completes without the live authorization its own gate requires | `crates/rsk-fido/src/`: `getassertion.rs:452-455` · `makecredential.rs:605-608` · `config.rs:245-247` · `credmgmt.rs:300` · retry ladder `clientpin.rs:800-893` · soft lock `state.rs:296-304` + `crates/rsk-device/src/ctap.rs:274-281` · reset window `reset.rs:262-268` · walk owner `state.rs:178-189`, `credmgmt.rs:363` |
| `NoCrossTransportTouchConsumption` | A presence decision produced for one transport is never applied to another — neither a confirm nor a cancel | `crates/rsk-device/src/presence.rs`: `Arbiter::pending_for` · `::request_cancel` / `::cancel_otp_wait` (the scope guards) · `ButtonWait::wait` (the `spent` latch). `firmware/src/presence.rs` keeps only the board half. **The stale-cancel drop that carries this property is the one at the wait's ENTRY.** The exit clear cannot substitute for it — a cancel latched by a dispatch that never entered `wait` is never seen by the exit — see "The cancel that no wait was open for" |
| `NoTokenAfterInvalidation` | A grant invalidated by a PIN change, PIN set, reset, `stopUsingPinUvAuthToken` or power cycle never authorizes again | `crates/rsk-fido/src/`: `state.rs:604-619` (`reset_pin_uv_auth_token`) · `state.rs:656-672` (`stop_using_token`) · `state.rs:706-719` (`expire_stale_token`) · `clientpin.rs:324-335` · `seed.rs:346-347` (`clear_ppuat`) |
| `NoAccessibleSecretWithoutGate` | No live secret is reachable while the gate record that protects it is gone | `crates/rsk-fido/src/`: `reset.rs:217-260` (`is_fido_gate_fid`) · `reset.rs:98-120` (phase order) · `credmgmt.rs:271-288` (`authorized_by_ppuat`) · `clientpin.rs:227-231`, `:904-908` |
| `NoUnmanageableCredential` | Every live credential is reachable by the management surface (its `EF_RP` entry exists) | `crates/rsk-fido/src/`: `credential.rs:875-926` (registration write order) · `credmgmt.rs:719-816` (`delete_credential` / `decrement_rp`) · `passkeys.rs:89-155` (`for_each_rp`, the `EF_RP` walk the display lists from) |
| `ResetNeverWeakensSurvivingState` | No prefix of an `authenticatorReset` — torn or complete — leaves a surviving usable secret whose gate has already gone, where "surviving" counts the RAM copy of the seed as well as the flash record | `crates/rsk-fido/src/`: `reset.rs:36-130` (`reset` and its flash half `wipe`: session then seed then two phases) · `reset.rs:104-107` (`ctx.state.reset()` ahead of every flash write) · `reset.rs:132-178` (`sweep`, and the `Err` at `:159-163` that leaves the device running) · `reset.rs:217-260` (`is_fido_gate_fid`, incl. `EF_BACKUP_SEALED`) · `reset.rs:315-323` (`survives_factory_reset`) · `crates/rsk-fido/src/lib.rs:107-116` (`Ctx::load_keydev`, the RAM copy that wins) · `state.rs:542-552` (`FidoState::reset`, what drops it). Shipped twin for its third clause: `reset_tests.rs::a_torn_reset_never_unseals_a_surviving_seed` |

### Two more that are not among the six, and three clauses that now have names

`ResetNeverWeakensSurvivingState` is a conjunction of three clauses, and
`Solo_*` names an **invariant, never a clause** — which mattered more than it
sounds. All four reset-family mutants reported that invariant and all four
traces were its third clause, so "27 of 27 caught by the invariant that names
it" was true while two thirds of one invariant had no owner at all. The clauses
are named now — `ResetKeepsThePinGate`, `ResetKeepsTheAlwaysUvGate`,
`ResetKeepsTheBackupSeal` — and "The clause nobody owned" below is the grid of
which mutant breaks which.

And two structural facts that are **not** requirements: each is a property of
the shipped tree that an argument elsewhere in the model rests on, and an
argument nothing checks is the shape that has cost this model most.

| Claim | What it says | Why it is asserted rather than argued |
|---|---|---|
| `RamNeverOutlivesFlashSeed` | `ram => store.seed` | It is *why* `SeedReachable`'s `ram` disjunct is inert. Measured once over 17 190 324 states, written down, then relied on — so the day it stopped being true would have been a discovery, not a red row |
| `NoLiveTokenWithoutPinRecord` | `tok.live => pin.set` | The sentence `ConfigGuard`'s justification is made of, and the same sentence that makes the alwaysUv-with-no-PIN conjunct on mc/ga inert. **Already refuted once**: modelling only the `keydev_dec` half of `ctx.state.reset()` left a live token outliving the deletion of `EF_PIN`, and the repair put the sentence back without checking it |

Both are on `Shipped.cfg` and deliberately **not** in `ALL_INV`: a mutant reports
the first invariant it violates, so a seventh in the 27 mutant configs would move
verdicts that are the record of which invariant names which defect. Each has its
own `Solo_*` run against `BugStateResetAfterWipe`, RED in both; the state counts
are `formal/runs.toml`'s, because a run count written into prose is a run count
that goes stale — these two had, by 17 and by 22 000, and no gate saw it.

Two of the six overlap by design and the overlap is stated rather than hidden:
`NoAccessibleSecretWithoutGate` is the **steady-state** claim on every path,
while `ResetNeverWeakensSurvivingState` is the **relational** one — it compares
the state a reset was handed against the state the reset produced, which the
steady-state form cannot see.

`EF_BACKUP_SEALED` is the one gate here that reads backwards: its **absence** is
the permissive state (`reset.rs:222-259`), so what a torn wipe can do is
*re-open* the one-time seed-export window over a seed it did not manage to
destroy. That is the audit run-36 class fix, and it is the third clause of
`ResetNeverWeakensSurvivingState`, not of the steady-state invariant — on a
fresh device the marker is absent and the seed is live, which is normal, so the
claim only means anything relative to a marker that existed.

The three flash-shaped invariants are asserted over **quiescent** states
(`Idle`) only. That is the strong reading, not a weakening: a multi-write
sequence is necessarily inconsistent between its writes, and what matters is
whether an inconsistency can *survive*. `PowerCut` leaves `op = NoOp`, so every
state a cut can strand the device in — and then serve requests from — is
quiescent.

### The `everSet` repair, and the trade it makes

`NoAccessibleSecretWithoutGate`'s state clause is

```
(store.cred # {} /\ store.seed /\ pin.everSet) => pin.set
```

and `pin.everSet` used to be a device-lifetime flag that only a *completed*
`ResetFinish` cleared. Once `PowerCut` modelled the firmware's boot-time
`ensure_seed` (see "Abstractions"), that became a false alarm in 18 states: a
torn reset leaves `everSet` set forever, so the clause blamed credentials the
owner created **afterwards**, on a key whose PIN they had themselves asked to
erase. Not a defect — a blunt ghost.

`everSet` now retires when the gate phase deletes `EF_PIN`, **but only over a
store the secrets phase has already emptied** (`PinRecordDeleted`). The
condition is the whole repair. Retiring unconditionally would also have matched
the words "retire when the gate phase completes", and it would have left the
clause **unfalsifiable by any reset-ordering defect at all** — delete `EF_PIN`
ahead of the secrets and the ghost would discharge itself on the way past. Read
it as an obligation: *this device holds secrets a PIN record is supposed to
gate.* Destroying the record with nothing left to gate discharges it; destroying
it with a secret still live **is** the violation, and it must not be able to
cancel its own alarm.

Measured both ways. With the condition, `BugResetGatesFirst` still falls solo on
this invariant in 454 454 states. Without it, that run comes back green.

## Can these invariants fail? — the mutation experiment

An invariant no bug can violate is the TLA+ analogue of a test that cannot
fail, and this project has been bitten by that class repeatedly. So every
invariant carries at least one mutant that must break it. Each `Bug*` switch
rebuilds a real RS-Key defect or removes a defence the tree currently has;
`Solo_*.cfg` checks **only** that mutant's own target invariant, so a mutant
caught by a sibling cannot be mistaken for one that names its own.

"Caught in" is the `Solo_*.cfg` run's distinct-state count — the run that
checks **only** the named invariant. **Read it as an order of magnitude, not a
figure**: a counterexample search halts at the first violation, so the count is
worker-scheduling dependent and moves between runs of the identical command
(`Solo_BugPanelCancelable` measured 184 at one worker, 223 and 228 at two, 256
at four, 153 at eight). The verdict and the invariant are the result; the count
says how deep TLC had to go to find it, roughly.

| Mutation switch | Removes | Target invariant | Caught in |
|---|---|---|---|
| `BugResetGatesFirst` | `reset.rs:127-128` phase order | `ResetNeverWeakensSurvivingState` | 2 352 states |
| `BugBackupSealedNotAGate` | `reset.rs:222-259` — `EF_BACKUP_SEALED` back in phase 1 (audit run-36) | `ResetNeverWeakensSurvivingState` | 2 347 states |
| `BugCredBeforeRp` | `credential.rs:875-926` write order | `NoUnmanageableCredential` | 820 states |
| `BugDeleteRpBeforeCred` | `credmgmt.rs:759-767` — `decrement_rp` ahead of the `EF_CRED` delete | `NoUnmanageableCredential` | 111 503 states |
| `BugTokenSurvivesPinChange` | `clientpin.rs:335` | `NoTokenAfterInvalidation` | 15 299 states |
| `BugSetPinKeepsPpuat` | `clientpin.rs:227-231` | `NoTokenAfterInvalidation` | 416 314 states |
| `BugChangePinKeepsPpuat` | `clientpin.rs:324-328` | `NoTokenAfterInvalidation` | 11 183 states |
| `BugStopUsingKeepsPerms` | `state.rs:661-662` zeroing perms | `NoTokenAfterInvalidation` | 1 404 states |
| `BugNoConsumeAfterUp` | `state.rs:641-654` (GHSA-wqjm-653g-hgw3) | `NoAuthorizationBypass` | 275 564 states |
| `BugUnscopedCancel` | `Arbiter::request_cancel`'s scope check | `NoCrossTransportTouchConsumption` | 127 states |
| `BugTouchNotSpent` | `ButtonWait::wait`'s `spent` latch | `NoCrossTransportTouchConsumption` | 5 717 states |
| `BugSoftLockLostOnWarmReset` | `ctap.rs:128` `PinLock` carry | `NoAuthorizationBypass` | 4 993 states |
| `BugWarmResetReopensWindow` | `reset.rs:267` `!warm_boot` | `NoAuthorizationBypass` | 126 states |
| `BugCmWalkIgnoresChannel` | `state.rs:182` channel equality | `NoAuthorizationBypass` | 1 242 states |
| `BugSeedDoesNotLead` | `reset.rs:108-120` / `fs.rs`'s `first` — the pre-0x08BF wipe | `NoUnmanageableCredential` | 55 765 states |
| `BugWrongPinKeepsToken` | `clientpin.rs:860` — the pre-E38 tree, a mismatch that keeps the token | `NoTokenAfterInvalidation` | 623 states |
| `BugConsumeKeepsMcGa` | `state.rs:645-651` — a §6.5.5.7 triad narrowed to the config permissions | `NoAuthorizationBypass` | 3 383 states |
| `BugNoDropStaleCancelAtEntry` | the shared dispatch-scope clear (`crates/rsk-device/src/presence.rs:103-110`) | `NoCrossTransportTouchConsumption` | 151 states |
| `BugStateResetAfterWipe` | `reset.rs:104-107` — `ctx.state.reset()` moved back behind the flash work, which is the regression E76's own review caught | `ResetNeverWeakensSurvivingState` | 38 880 states |
| `BugPanelCancelable` | the panel half of `request_cancel`'s scope test (`crates/rsk-device/src/presence.rs:123-127`) — E45's ruling | `NoCrossTransportTouchConsumption` | 230 states |
| `BugHostPreemptsLocalWait` | the button's owner, at **all four** `*Start` sites — the name is the case it was found on, a host command opening a wait over a live on-panel ceremony | `NoAuthorizationBypass` | 46 states |
| `BugLocalPinIgnoresBudget` | the pad honouring the exhausted `EF_PIN` counter (`crates/rsk-display/src/gates.rs:129-131`) | `NoAuthorizationBypass` | 10 370 states |
| `BugPpuatIsAGate` | `eab4b5c` — `EF_PAUTHTOKEN` back in the deferred phase, where a torn wipe strands a grant with no PIN | `NoAccessibleSecretWithoutGate` | 218 421 states |
| `BugPinWriteBeforeRevoke` | `clientpin.rs:227-231` / `:324-328` — the new verifier landing before the persistent grant is revoked, at both PIN flows | `NoTokenAfterInvalidation` | 5 296 states |
| `BugUnscopedOtpCancel` | `cancel_otp_wait`'s own scope test (`crates/rsk-device/src/presence.rs:131-142`) — the second writer of the same cancel flag | `NoCrossTransportTouchConsumption` | 237 states |
| `BugLocalPinKeepsToken` | `ends_host_token` (`crates/rsk-display/src/gates.rs:142-149`) — E66, the panel's PIN pad as a fourth door | `NoTokenAfterInvalidation` | 1 662 states |
| `BugSetPinOverExisting` | `clientpin.rs:201-203` — setPIN refusing to overwrite a live PIN | `NoAuthorizationBypass` | 741 states |

And the three that break a **liveness** property rather than an invariant. They
are a separate `LIVE_BUGS` list in `gen-configs.sh` on purpose: a wedge is a
perfectly safe state, so putting them in the table above would have meant three
mutants nothing catches.

| Mutation switch | Removes | Target property | Caught in |
|---|---|---|---|
| `BugAssertWedgesOnTimeout` | only a confirm completes a getAssertion | `EveryOpQuiesces` | 79 523 states |
| `BugWaitScopeNotCleared` | `worker.rs:615` `set_wait_scope(SCOPE_NONE)` | `EveryWaitReleases` | 76 446 states |
| `BugWalkNeverExpires` | `state.rs:730-736` `expire_stale_sequences` | `EveryWalkCloses` | 93 607 states |

**Two mutants need a companion, and that is a result — IN THE MODEL.** Read the
next paragraph with that qualifier, because one of the two was carrying it into
the code without measuring: `unreachable` in `comutants.toml` had been written
from a TLC state count. `BugBackupSealedNotAGate` rebuilds audit run-36's class —
the backup marker swept ahead of the seed it protects — and once the seed leads
the wipe unconditionally (0x08BF) the window it re-opens is over a seed that is
already gone, so it is **not falsifiable on its own any more in this model**.
The CODE is a different question and answers the other way: demote
`EF_BACKUP_SEALED` out of `is_fido_gate_record` and the marker goes in the
secrets phase, over a seed a medium refused. Its row is `killed` now, and the
generated table below says so where this paragraph used to be the only account. `BugSetPinKeepsPpuat` went the same way under `eab4b5c`: with
the grant swept in phase 1 and `EF_PIN` in phase 2, and phase 2 unable to start
until phase 1 is empty, `~pin.set /\ gate.ppuat` is unreachable — so setPIN can
never meet a stranded grant to keep. That is not an inference: it is the same
fact `NoAccessibleSecretWithoutGate`'s new structural clause asserts, and the
clause is green on the whole reachable space. Measured from the other side too —
without its companion the mutant explored **40 459 667 distinct states without a
counterexample** before the run was stopped, against 639 550 with it.

Both carry their companion from a `companion_bug` table in `gen-configs.sh`. A
mutant that stops firing because a fix subsumed it is worth knowing; a mutant
that stops firing silently is the failure this file exists to avoid.

The structural clause reads the grant ISSUED to a platform (`gate.ppuat`), not the
record, and has to. Since `ea63a56` `ensure_seed` mints `EF_PAUTHTOKEN` beside the
seed, so a factory key holds a record (`gate.ppuatRec`) with no PIN behind it, an
unlocked key's boot mints one a PIN change revoked, and a finished reset rotates
it: over the record, the clause would call the factory state a defect. The
recording, C's alpha and γ all observe the record; a holder exists only after
`MintPpuat`, and tier A calls the record's own appearance `ProvisionGrant`.

**31 of 31 mutants are caught, each by the invariant that names it**, and 3 of 3
liveness mutants by the property that names them, and the one fairness-shape
mutant by `OpAdvancesIsOneActivity`.
`NoAccessibleSecretWithoutGate` is the one invariant no switch names as its
target; `BugResetGatesFirst` breaks it too, and
`Solo_NoAccessibleSecretWithoutGate.cfg` shows that alone in 454 454 states.
The shipped tree breaks it as well — see finding 2.

### Co-refutation — generated phase-2 fidelity baseline

The model column is the RED `Mut_*.cfg` result above. The code column is the
same defect re-injected into production Rust by `scripts/comutate.py`; the table
is published only after a complete run and the merge gate rejects a stale
block. Later model modules have their own batches below. This started as the
roadmap's original 28-row phase-2 denominator and is 31 now: the denominator
tracks the `Mut_*` roster, and a fixed number here would be a claim about a tree
that has gone.

#### The direction it does not run in, and the first thing that came back

Co-refutation asks whether the code level catches what the model catches. It has
never asked the reverse — whether the model catches what the code level misses —
and that is the question the pair's fidelity actually turns on. The reverse pass
is mechanical: `cargo-mutants`' MISSED set (no unit test kills it), intersected
with the lines the model *itself cites*, is a list of code the model claims to
describe and nothing tests.

First batch, over the reassembler and the store (`ctaphid.rs`, `fs.rs`,
`powercut.rs`), ran 394 mutants for 88 MISSED, of which **12 sit on a line the model cites**. Triaged, they
split three ways, and the split is the point.

| | |
|---|---|
| **Equivalent, not a defect** | `ctaphid.rs:483` `\|` → `^` on `(f[5] << 8) \| f[6]` — disjoint bits, the two operators agree |
| **Fail-safe direction** | `ctaphid.rs:484` `>` → `>=` refuses an exactly-maximum message: stricter, so `NoBufferOverrun` still holds. `fs.rs:264` and `fs.rs:312` `\|=` → `&=` clear *decided* bits, which sends more reads to the reliable backend |
| **Model-blind** | the dynamic-file registry in `scan` (`fs.rs:296` and `fs.rs:321`, three mutants), `try_has_data`'s zero-length test (`fs.rs:409`), `factory_wipe`'s 64-key batch bound (`fs.rs:569`), the registry retain in `delete` (`fs.rs:675`), and **`meta_delete`'s fault guard (`fs.rs:954`)** |

The last one was worth the exercise on its own. `Fs::meta_add_reserve` refuses a
FAILED EF_META read and the model carries that as `BugMetaAddDropsOnFault`; its
sibling `Fs::meta_delete` has the identical guard at `fs.rs:956`, and **nothing
held it at either level**. No test killed it, and `MetaDelete` was modelled as an
unconditional single write with no read to fail. Worse than a lost delete: the
mutant caches EF_META as *absent*, and the next `meta_add` legitimately trusts
`known_absent` and rebuilds the blob from empty (`fs.rs:917`), so the records go
on the write **after** the defect. That is why it is `NoFalseMetaAbsent`,
SEC-STORE-004, a step recorder — once the cache has lied, the losing write is
correct code and no state predicate over `meta` can tell the two apart.

Closed at both levels in one pass: the model gains `metaAbsent`, the fault
disjunct and the invariant (`Store.cfg` 272 → 364 distinct, still GREEN and
exhaustive; `StoreMut_BugMetaDeleteDropsOnFault` RED in 57);
`a_faulted_ef_meta_read_never_caches_the_blob_as_absent` closes the Rust half,
proved by driving the real mutation — **exactly one test fails, and on the
assertion that names the defect** rather than its inverse.

The other five model-blind rows are closed as **test** gaps, not model gaps, and
the distinction is deliberate: the dynamic-file registry is the capacity budget's
bookkeeping and `factory_wipe`'s 64-key batching is a loop bound, neither of
which this module carries or should. Four tests own them —
`a_boot_scan_registers_every_dynamic_key_and_neither_shared_record` (three
mutations at once), `a_delete_frees_its_own_registration_and_no_other`,
`an_empty_record_is_not_data`, `a_factory_wipe_clears_more_keys_than_one_batch_holds` —
and each was proved by driving its real mutation, one at a time, with the whole
suite watched: six for six, exactly one failure each, always the intended test.

**One of those six came back SURVIVED on the first pass, and the test was mine.**
`retain(|f| f != fid)` inverted keeps exactly one entry too — just the wrong one
— so an assertion on `free_dynamic()`'s *count* held while the registry now
listed a deleted key and had dropped a live one. Re-writing the survivor is what
separates them: under the defect it is not registered, so the budget moves. The
count-only version would have shipped as a test that cannot fail, and only
driving the mutation said so.

#### Batch two, and the first measured answer to "what does the model buy"

The same pass over the other 23 property-tagged files — 4 357 mutants, 3 124
measured before the run was interrupted — returned **572 MISSED, of which 78 sit
on a line the model cites**. The whole 78 are not triaged; three were, chosen
because each maps onto an invariant this page already claims, and all three came
back the same way:

| Site | The defect | The model's own mutant |
|---|---|---|
| `crates/rsk-fs/src/lib.rs:64` | `request_rescrub` → `()`: the at-rest lap is never re-armed | `BugRekeyKeepsTheMarker`, RED on `MarkerNeverLies` |
| `crates/rsk-oath/src/lib.rs:1315` | `deselect` → `()`: the VALIDATE unlock outlives its selection | `BugSelectKeepsOtherApplet`, RED on `NoStatusOutsideItsSelection` |
| `crates/rsk-piv/src/lib.rs:410` | `deselect` → `()`: the verified PIN outlives its selection | the same |

That is **model-catches** three times: a defect the suite could not tell from
correct code, on a line carrying the property's own tag, which the model reddens.
It is the first quantitative thing this apparatus has said about its own worth,
and it is worth exactly three rows — not a claim about the other 75.

All three code halves are closed now, each proved by driving its real mutation
with the whole suite watched: `requesting_a_rescrub_clears_the_hardened_marker`,
`a_deselect_drops_the_validate_unlock`, `a_deselect_drops_the_pin_status`, one
failure each, always the intended test. Note what the first one meant for M7's
recorded exclusion: co-refutation skipped `RSKeyBootHardening` because
`firmware/` has no host tests — but `request_rescrub` lives in `crates/rsk-fs`,
is host-testable, and had no test. The exclusion was reasoned about the module
and quietly covered a crate it did not have to. That thread is pulled to its end
below: the module's three switches are registered co-mutants now.

The completed sweep is 4 357 mutants, **716 MISSED, 98 on a cited line**. Eight
of the 98 are triaged so far, taken from the PIN and selection paths because
those are where a hole costs the most:

| Mutation | Verdict | Owned by |
|---|---|---|
| `crates/rsk-sdk/src/applet.rs:449` `==` → `!=` — the dispatcher's reselect decision | **model-catches**: `BugReselectResetsStatus` / `ReselectPreservesAccessStatus` | `reselect_is_true_only_for_the_applet_already_current` |
| `clientpin.rs:1422` `+` → `*` — the padded-length bound, since bcd `0x0A74` the ceiling of the newPinEnc gate `set_pin` and `change_pin` share | **model-blind, real** | `set_pin_judges_the_new_pin_length_as_a_yubikey_does`, `change_pin_judges_the_new_pin_length_as_a_yubikey_does` |
| `clientpin.rs:354` `\|\|` → `&&` — the legacy token's argument check | **model-blind, real** | `the_legacy_get_pin_token_refuses_an_rp_id` |
| `clientpin.rs:422` `\|` → `^` on `PERM_MC \| PERM_GA` | equivalent — `0x01` and `0x02` are disjoint | — |
| `clientpin.rs:838` `&&` → `\|\|` — the kbase-migration fallback | equivalent by construction: the inner `ct_eq` cannot match in either case the widened guard admits | — |
| `clientpin.rs:1429` `>` → `<` — the same ceiling, compared | **model-blind, real** since bcd `0x0A74`: every protocol-one setPIN and changePIN is refused, where the `!=` below the old bound still refused and only the status word moved | `change_pin_over_protocol_one` |
| `clientpin.rs:256-258` deleted — pinHashEnc's length gate, the `\|\|` half of one guard until bcd `0x0A74` | **the guard was load-bearing**: without it a short `pinHashEnc` reached the decrypt and spent a PIN retry, and an over-long one met a slice-index panic until that copy was checked — see below. Since bcd `0x0A75` the decrypt after the MAC refuses anything but one block, so without the gate every wrong length answers `0x33` there instead of `0x02` here, and none spends a retry | `change_pin_refuses_a_pin_hash_of_the_wrong_length`, `change_pin_judges_the_pin_hash_length_as_a_yubikey_does` |

The row that stood open longest is closed by reading where its widened guard
leads. `pinHashEnc` comes straight from the CBOR decoder and nothing else bounds it;
`macd` is `[0u8; 112]`, and `change_pin` copied `newPinEnc ‖ pinHashEnc` into
it **before** verifying the MAC. With `||` the length pair is refused together;
with `&&` a request whose `newPinEnc` is the right length and whose
`pinHashEnc` is not walks past it. Driven at both protocols, then:

```console
panicked at crates/rsk-fido/src/clientpin.rs:259:9:
range end index 128 out of range for slice of length 112
```

64 + 64 on protocol one, 80 + 80 on protocol two. So the consequence was an
unauthenticated panic and the guard is load-bearing, not redundant — and nothing
drove it, because no test had ever sent a `pinHashEnc` of the wrong length.
Since the host-bytes deny landed, that copy (`clientpin.rs:268-273`) answers the
guard's own `InvalidParameter`, and an over-long hash no longer tells `&&` from
`||`. The test also sends an empty one, which the widened guard lets through to
the MAC-checked decrypt: `PinInvalid` on both protocols, and a retry spent.
Since bcd `0x0A74` newPinEnc has a gate of its own ahead of this guard, a
YubiKey 5.8.0's, and the longest pair the two let through, 80 + 32, fills
`macd` exactly.

Two of those are real defects the suite could not see, and the second one names
a whole missing dimension rather than a line: **`PinProto::One` appears once in
`clientpin_tests.rs` against twenty-five uses of `Two`**, so every length rule in
`changePIN` was measured at `PADDED_PIN_LEN + 16` and never at `+ 0`. Written
`*` instead of `+`, that expression turns the over-long guard into "refuse every
changePIN" on protocol 1 — a complete denial of the command, invisible to a
suite that only speaks protocol 2. The legacy-token one is the same shape one
door over: `issue_token` is handed `req.rp_id` whatever the subcommand, so
relaxing the guard mints a **subCommand-5 token bound to an rp the caller
named**, which CTAP 2.1 §6.5.5.7 does not allow.

The dispatcher row is the third `model-catches`, and the cleanest: every fake
applet in `applet_tests.rs` took `_reselect` and ignored it, so the flag the
whole seam module is about was handed to nobody who looked.

#### The ninth row, and the column number that decided it

`crates/rsk-piv/src/lib.rs:1395` `&&` → `||` is the sharpest thing this pass has
produced. The PIV PIN gate ends in

```rust
if !matched && dev.otp_key.is_some() && ct_eq(&dev.without_otp().pin_derive_verifier(pin), stored)
```

and `&&` binds tighter than `||`, so relaxing the **second** one leaves
`(!matched && otp_key.is_some()) || ct_eq(..)`. On an OTP-provisioned device any
**wrong** PIN satisfies the left side, short-circuits past the comparison, and
falls into the migration body — which calls `put_pin_verifier` with the PIN just
offered and sets `matched = true`. Wrong PIN accepted, and stored as the new one.

Why no test saw it: the fallback is only reachable when `otp_key.is_some()`, and
every PIV test that offers a **wrong** PIN runs on a device without one. The one
test that does provision an OTP key only ever offers the correct PIN.
`a_wrong_pin_is_refused_on_the_kbase_fallback_path` closes it — proved by driving
the real mutation, one failure, the intended test.

**And the first attempt at that proof was a red for the wrong reason.** The
report reads `1217:9`; the *first* `&&` is `1216:9`. Mutating 1216 turns eighteen
existing tests red, which reads as "cargo-mutants was wrong about this being
MISSED" — it is not, they are different mutants one line apart. The column
number is what separated them, and nothing but re-reading the report would have.
The FIDO twin at `clientpin.rs:838` looks identical and is **not**: there the
`ct_eq` sits inside the block rather than in the condition, so a widened guard
still cannot write. Same shape, opposite verdict, and only reading both bodies
says which.

#### Seven more, and two of them the tree had already tested one applet over

| Mutation | Verdict | Owned by |
|---|---|---|
| `crates/rsk-fido/src/reset.rs:151` `<` → `<=` — `sweep`'s 64-key batch bound | test gap; the mutation indexes past `keys` | `a_reset_sweeps_more_secrets_than_one_batch_holds` |
| `crates/rsk-openpgp/src/pin.rs:259` `&&` → `\|\|`, and the same guard → `true` | test gap; a record too short to be `[len, fmt, verifier]`, or with a zeroed length, read as a verifier | `a_malformed_pw_record_is_reference_not_found_not_a_verifier` |
| `crates/rsk-openpgp/src/pin.rs:253` `<` → `<=` | fail-safe — a short `EF_PW_PRIV` makes a live reference answer `PIN_BLOCKED`; wrong, but in the refusing direction | recorded |
| `crates/rsk-openpgp/src/pin.rs:982` guard → `true` | effectively equivalent — an empty `EF_RC` yields `rc_len = 0`, and the `check_pin` below re-reads `EF_RC` and refuses on its own guard | recorded |
| `crates/rsk-fido/src/reset.rs:166` `>` → `>=` | conformance in three applets of four — the runaway valve trips one delete early, and `deleted` differs from `>` only where it lands EXACTLY on the budget. Unreachable where each `sweep` call counts its own phase over a fid space smaller than the budget: FIDO 1034 + 5 against 1039, OATH 255 + 2 against 257, PIV 764 + 4 against 768 (all measured). **OpenPGP is the exception** — one `deleted` is SHARED across both phases (`crates/rsk-openpgp/src/terminate.rs:184`, outside the `for gates` loop) over 1049 fids, and its 64-key batch DIVIDES the 512 budget, so `deleted == 512` is reachable and `>=` would fail a TERMINATE that `>` completes. Green in all four when driven, because no fixture holds 512 live OpenPGP records — a property of the FIXTURE, not of the behaviour | recorded |
| `>` → `==` at all four valves — `crates/rsk-fido/src/reset.rs:166`, `crates/rsk-oath/src/lib.rs:1800`, `crates/rsk-piv/src/files.rs:690`, `crates/rsk-openpgp/src/terminate.rs:216` | **the valve stops guarding**: `deleted` rises a whole batch at a time and can step past the budget without ever equalling it. It was never the cardinality that made this undrivable — a medium that answers `Ok` and keeps the record runs 1039 out of FIVE files. It was the BATCH: both runaways the tree had re-yield ONE fid, and 1 divides every budget, so the mutant merely trips one delete early there and each test passes it by construction. OATH and OpenPGP reached the valve with nothing at all — their fault backends ERROR, which stops the sweep at a `?` above it | `a_sweep_that_never_converges_stops_inside_its_delete_budget` (FIDO, OATH, PIV) + `a_wipe_that_never_converges_stops_inside_its_delete_budget` (OpenPGP) |

Both closures are the tree's own rule about sweeping by class rather than by
site, and both were one applet away from being closed already. PIV has
`reset_sweeps_more_files_than_one_batch` for its reset; FIDO's `sweep` is the
same 64-key loop and had nothing. PIV has
`a_poisoned_reference_keeps_every_exit_it_had` for a zeroed PIN record; OpenPGP's
`check_pin` reads the same shape and had nothing. Neither gap needed a new idea
— only the question "who else does this".

#### Eight more, and the cardinality lesson one layer down

`decrement_rp` addresses its slot four times — read, delete, nickname-delete,
write-back — and **every one of them could have been `EF_RP - j`** with the
suite green. The match beside them, `m >= RP_PREFIX && hash == wanted`, could
have been `||` and matched on length alone. The reason is exactly what
`formal/scopes.txt` records one layer up: the tests ran at **cardinality one**,
where `EF_RP + 0` and `EF_RP - 0` are the same file and the only slot is always
the right one. Two relying parties in distinct slots, one of them carrying two
credentials so the write-back path is reached, and a planted nickname on each —
and four of the five fall. `for_each_rp`'s skip needed the other axis: a record
too short for its own header, and a zeroed count.

One row is left open and it is a decision, not a test. `for_each_rp` skips at
`n < RP_PREFIX`; widening that to `<=` survives, and the measurement says why —
a record of exactly `RP_PREFIX` bytes is **enumerated today**, because
`unseal_rp_id` falls through to its legacy cleartext domain and an empty tail
decodes as the empty string, so a header with no payload arrives as a relying
party whose `rp_id` is `""`. The mutation makes the code stricter, which is
arguably better; the tree has no opinion on that boundary, and a test pinning
either side would cement an accident rather than record a rule.

#### Nine more, and two of them are not gaps at all

Not every MISSED row is a hole, and this batch is where the other two verdicts
earn their place.

`SUPPORTED_CAPS` is `CAP_FIDO2 | CAP_U2F | CAP_OPENPGP | CAP_OATH | CAP_OTP |
CAP_PIV`, and five separate mutations turn one `|` into `^`. The capability bits
are `0x200`, `0x02`, `0x08`, `0x20`, `0x01` and `0x10` — disjoint powers of two,
so the two operators agree. **Equivalent, all five**, and reading the constants
is the whole proof.

`persist_dev_conf` refuses a merged configuration over `EF_DEV_CONF_MAX`, and
relaxing that `>` to `==` or `>=` survives. Measured rather than assumed: the
cap is `MIN_CONFIG_RES_CAP − CONFIG_TLV_FIXED` = 64 − 22 = **42 bytes**, and the
APDU layer refuses a blob of unknown tags outright — 32 bytes and 80 bytes both
come back `6A80` before `persist_dev_conf` is reached. The known writable set
cannot merge past 42. So the inner check is defence in depth against a shape the
current tag vocabulary cannot produce: **unreachable**, the same verdict
co-refutation records for a defect a shipped fix made impossible, not a test gap.

What was a gap is the CCID wrapper, and the two directions came apart under
re-measurement. `CcidApplets::factory_wipe` returns whether the wipe completed
and its caller turns that into a reboot; replacing the whole function with `true`
OR with `false` once left the suite green. Audit run-32 is what the `true`
direction costs — a wipe reporting a range clear it never enumerated, with the
trusted display painting "RS-Key erased" over live credentials.

`a_completed_factory_wipe_reports_true_and_leaves_nothing` already kills both of
those, and the `false` one is worth naming separately: a refused wipe is a
fail-safe direction, wrong but refusing, and what makes it a kill is the *other*
assertion — the whole-function replacement erases nothing, so the credential it
reports on is still there. What survived was the narrower **laundering** mutant,
`.is_ok()` → `true`: the wipe runs, fails, and the wrapper reports the reboot
anyway. That one had nowhere to be observed, because `Env` was wired to
`RamStorage` and cannot fail.

`Env` is generic over its backend now, and
`a_refused_factory_wipe_is_never_reported_as_a_completed_one` drives both of
`Fs::factory_wipe`'s refusals through the wrapper — a walk it could not finish,
and a backend `remove` that errored (`storage::faults::RemoveStuck`) — with the
credential still live on the medium in each. Driven rather than argued:
`.is_ok()` → `true` fails exactly that one test of the crate's 77, on "a wipe
that never enumerated the store must not report the range clear", and each half
kills it on its own.

The obligation is **flavour-conditional**, and the test carries the same gate the
function does: `#[cfg(not(feature = "strict-config"))]`, because the strict image
has no management RESET to wipe with. Dropping that gate is caught by the
`clippy (strict-config host)` row — `no method named factory_wipe` — and not by
`cargo test -p rsk-device`, which is the row a reader would expect to own it.

The wrapper and both tests are gone since bcdDevice 0x0A01, with the Management
reset they served: a YubiKey 5.8.0 has no reset on that applet, and the rescue and
vendor `1E`/`1F`, sent while Management was selected, reached it. The trusted
display's reset is the one caller of `Fs::factory_wipe` left
(`crates/rsk-display/src/pin.rs:769-779`), and it carries the same `.is_ok()`.

What stays open is the layer below. `Fs::factory_wipe` is still not a producer in
the store transition map: `RSKeyStore!Next` offers `Put`, `MetaAdd`,
`MetaDelete`, `Delete`, `Confirm`, `Scan` and `Reboot`, and a factory wipe is
none of them — it calls `Storage::remove` straight, past `Fs::delete`, so it
drops no metadata record and runs no `mark_absent`. On the refusal path that is
visible state: the cache reset at the end of the sweep is never reached, so
`present`/`decided` and the dynamic-file registry keep counting records the
medium no longer holds, and the worker does not reboot away from them. Modelling
it is stage-2's second reset producer, it needs its own actions, mutants and
verdict-registry entries, and no `check.sh` row runs TLC to falsify them — so it
is the maintainer's, alongside the registry protection it depends on.

Two size-arithmetic rows in `rsk-devconf` (`CONFIG_TLV_FIXED`, and the room
computation in `config_tlv`) survive because no test is tight against the
response buffer's edge. Recorded, untriaged.

#### The OTP slot's flag merge, and an asymmetry inside one test

`SLOT_UPDATE` merges three flag bytes, each under its own update mask, and the
existing `update_merges_flag_masks_only` pins two of them — through `status-ext`,
which carries `tkt` and `cfg` and **no ext byte at all**. So the third merge was
observable nowhere, and both of its mutations survived: `stored & !MASK` losing
its `!`, and the `|` that folds in the update becoming `&`.

`EXTFLAG_UPDATE_MASK` is `0xFF` — every extended-flag bit is updateable, so the
shipped semantics is *replacement*, not merging. Reading the stored record
directly (`tests.rs` is a `#[path]` child module, so the applet's own
`read_slot_m` is in reach) and asserting the byte stands alone kills both.

`rsk-otp` is fully triaged now — all 25 of its rows on cited lines. **20 killed**
by four tests, **3 equivalent**, **2 unviable** (they do not compile, which is
the verdict `cargo-mutants` gives them too). The eight that closed together are
UPDATE's own validation: the slot bound, the length floor, both RFU bytes, the
CRC and the `base + p2` that decides which slot is addressed at all. Every one
of those rules is already pinned on the CONFIGURE path by
`configure_validates_crc_and_rfu`, and UPDATE repeats all of them and had none —
**the third time in this pass that a rule was tested one door over and not
here.**

The three equivalents are worth their own line, because they look like the
dangerous kind. `merged[X] = (stored[X] & !MASK) | (data[X] & MASK)` folds two
operands that live on **complementary bit sets**, so `|` and `^` cannot
disagree; the mutation is real, the behaviour is not. All three of the crate's
`| → ^` rows are that shape, and the three `delete !` rows beside them — which
break the complement and therefore the disjointness — all fall.

One more from the same crate, and it is the conjunction rather than the mask:
`cfg & CFG_CHAL_YUBICO != 0 && tkt & TKT_CHAL_RESP != 0` is what makes a
challenge-response slot type nothing on a press. Relaxed to `||` it silences a
slot carrying only one of the two bits — a press that should have produced an
OTP produces nothing. No slot in the suite carried one bit alone, so the
conjunction was free. Two slots, one bit each, close it.

#### The panel's key grids, and a date helper nobody could reach

Two more crates close together, and both were held by the same absence: a test
that walks a **grid** rather than a case.

`rsk-ui`'s thirteen rows are the touch hit-test — the loop bounds in `hit_pin`
and `hit_rename`, both `+` inside `t9_key_rect`, the centring arithmetic in
`T9_LEFT`, and `hit_del_hold` replaced outright. Nine fall to one test; four do
not compile, which is the verdict `cargo-mutants` gives them too.

The trap that test had to avoid is worth stating, because the obvious version of
it cannot fail. Asserting that a key's own centre hits that key is **self-
consistent under a wrong formula**: change `origin + i * (size + gap)` and the
computed centre moves with it, so the assertion holds over a broken grid. The
properties that do bite come from outside the formula — every key lies inside
the panel, columns advance left to right by exactly one gap, rows likewise, the
T9 block is centred on the panel — and, for the loop bounds, a tap **past the
last row and past the last column**. The first version had only the row probe,
and both column bounds survived it.

`rsk-rescue`'s `days_from_civil` is Hinnant's algorithm, and four of its
operators were free: the `m > 2` that picks the March-based month shift, the
`+ 2` in the day-of-year numerator, and the `− yoe / 100` that IS the Gregorian
century rule. That last one only differs once the year-of-era reaches 100, so a
table of recent dates cannot see it; 1900 and 2100 are in the table for exactly
that reason, alongside two February 29ths for the month branch.

#### The last nineteen, and a cap that stopped being a cap

The rows left at the end are `rsk-devconf`'s size arithmetic, and every one of them
survives. That is the answer, not a gap in it.

Five are equivalent by inspection: `SUPPORTED_CAPS` folds six capability bits
that are disjoint powers of two, so `|` and `^` cannot disagree. The other
fourteen mutate `CONFIG_TLV_FIXED`, from which `EF_DEV_CONF_MAX` is derived, and
each was driven and measured — `*` binds tighter than `+`, so a mutation
multiplies its two adjacent operands rather than re-associating the sum, and the
cap lands somewhere in **28..46** instead of 42. Every one of those is above 24,
which is the widest record the writer's own validator will accept: since
`well_formed_writable` grew a per-tag width table (audit run-34 #25), the widths
sum to 4+4+4+3+4+3+2. The cap is documented as making the writer and the smallest
transport meet exactly. It has not bound anything for two audits.

The test that appeared to hold it is the more useful finding.
`read_config_body_fits_the_smallest_transport_buffer` built its blob **from
`EF_DEV_CONF_MAX`**, so both sides of the comparison moved together and the only
thing it could observe was that the cap equals itself — and its single over-wide
entry failed the read gate, which routed the read to the synthesised fallback
instead of the echo path the test names. Its two assertions, non-empty and
self-consistent, were both satisfied by a response whose echo was **dropped
entirely**, which is the audit run-33 wedge itself. It now stores the widest
record below and reads it back into a buffer one byte short of the whole body,
the one place the echo's room arithmetic binds.

The replacement scans `writable_tag` over `0..=255` and takes each width from
`max_value_len`, so the record widens with the tag set rather than ageing beside
it; a writable tag with no width bound fails the test outright, because that is
the one change that makes the cap binding again. Driven against
`MIN_CONFIG_RES_CAP` 64 → 44 it reports `cap 22 is below the 24-byte record the
validator accepts`; against a widened `TAG_DEVICE_FLAGS` it reports the same
inequality from the other side. Neither number can drift into the other without
a red row now, and the constant's own comment says what actually binds.

#### Three boundaries nothing had crossed

The remaining singles are one shape each, and none of them is arithmetic.

`rsk-rescue`'s `fs_usage` sums the first 512 files and counts them all. No test
had ever put more than two files in the store, so relaxing `<` to `<=` — a write
to `fids[512]` on the 513th file — survived. The window is a named constant now,
and the test crosses it by exactly one file and asserts both halves of the
contract: the count stays exact past the window, the sum stops at it. Driven, the
mutant reports `index out of bounds: the len is 512 but the index is 512`.

`rsk-fido`'s `process_cbor` carries two rosters over the same commands — the
canonical-form gate and the dispatch match — and nothing tied them together.
Every vendor test calls `vendor()` directly, and the gate's own row for `0x41`
sends a malformed body, which is refused before the match is reached; so deleting
the `CTAP_VENDOR` arm left 579 tests green while the command answered
INVALID_COMMAND, the status a YubiKey keeps for a command it does not implement.
Driving all seven arms shows the shape exactly: the other six are killed by 5 to
44 tests each, `CTAP_VENDOR` by one, and that one is new.

`rsk-display`'s `ceremony_begin` drops a cancel an earlier wait left behind and
returns the LED status the exit restores. `Board::cancel_in` exists *because* of
the first half — its comment states the rule — and nothing ever read it back.
Three of four mutations fall to one test, including the whole-body replacement;
the fourth, dropping the touch LED during a synchronous wait, is not observable
from outside and stays open as such. Worth noting where the model already stood:
`NoCrossTransportTouchConsumption` holds this rule, and co-mutant 11
`BugNoDropStaleCancelAtEntry` is **co-refuted** — but it patches
`rsk-device/src/presence.rs`, the BOOTSEL wait. The display ceremony is a second
implementation of the same rule, and it was held by nothing at either level. That
is the third time in this pass that a rule already tested one door over was
missing here.

`Drop for FidoState` is closed as **not falsifiable by a host unit test**. The
impl zeroizes three secret fields and the fourth, `keydev_dec`, is a `Secret`
that wipes itself; observing either from inside the language means reading a
value whose destructor has run — which Miri, a weekly gate row, would report as
the defect. The risk it actually carries is a *new* secret field added without a
scrub, a compile-time question, not a test one: `drop` destructures `self` with
a pattern that names all twenty fields and no `..`, each one it does not wipe
bound to `_` beside the reason. Adding a twenty-first field stops the crate
compiling — driven: `error[E0027]: pattern does not mention field`, at `drop`.

<!-- phase2-comutants:start -->
<!-- Generated by scripts/comutate.py run --write-readme; do not edit. -->
| # | Mutant | Target invariant | Model | Code level |
|---:|---|---|---|---|
| 1 | `BugBackupSealedNotAGate` | `ResetNeverWeakensSurvivingState` | RED | **co-refuted** |
| 2 | `BugChangePinKeepsPpuat` | `NoTokenAfterInvalidation` | RED | **co-refuted** |
| 3 | `BugCmWalkIgnoresChannel` | `NoAuthorizationBypass` | RED | **co-refuted** |
| 4 | `BugConsumeKeepsMcGa` | `NoAuthorizationBypass` | RED | **co-refuted** |
| 5 | `BugCredBeforeRp` | `NoUnmanageableCredential` | RED | **co-refuted** |
| 6 | `BugDeleteRpBeforeCred` | `NoUnmanageableCredential` | RED | **co-refuted** |
| 7 | `BugForceChangeIgnored` | `NoAuthorizationBypass` | RED | **co-refuted** |
| 8 | `BugHostPreemptsLocalWait` | `NoAuthorizationBypass` | RED | **co-refuted** |
| 9 | `BugLocalPinIgnoresBudget` | `NoAuthorizationBypass` | RED | **co-refuted** |
| 10 | `BugLocalPinKeepsToken` | `NoTokenAfterInvalidation` | RED | **co-refuted** |
| 11 | `BugNoConsumeAfterUp` | `NoAuthorizationBypass` | RED | **co-refuted** |
| 12 | `BugNoDropStaleCancelAtEntry` | `NoCrossTransportTouchConsumption` | RED | **co-refuted** |
| 13 | `BugNoTouchRequired` | `NoAuthorizationBypass` | RED | **co-refuted** |
| 14 | `BugPanelCancelable` | `NoCrossTransportTouchConsumption` | RED | **co-refuted** |
| 15 | `BugPinWriteBeforeRevoke` | `NoTokenAfterInvalidation` | RED | **co-refuted** |
| 16 | `BugPpuatIsAGate` | `NoAccessibleSecretWithoutGate` | RED | **co-refuted** |
| 17 | `BugResetGatesFirst` | `ResetNeverWeakensSurvivingState` | RED | **co-refuted** |
| 18 | `BugSeedDoesNotLead` | `NoUnmanageableCredential` | RED | **co-refuted** |
| 19 | `BugSetPinKeepsPpuat` | `NoTokenAfterInvalidation` | RED | **unreachable** |
| 20 | `BugSetPinOverExisting` | `NoAuthorizationBypass` | RED | **co-refuted** |
| 21 | `BugSoftLockLostOnWarmReset` | `NoAuthorizationBypass` | RED | **co-refuted** |
| 22 | `BugStateResetAfterWipe` | `ResetNeverWeakensSurvivingState` | RED | **co-refuted** |
| 23 | `BugStopUsingKeepsPerms` | `NoTokenAfterInvalidation` | RED | **co-refuted** |
| 24 | `BugTokenSurvivesPinChange` | `NoTokenAfterInvalidation` | RED | **co-refuted** |
| 25 | `BugTokenlessIgnoresAlwaysUv` | `NoAuthorizationBypass` | RED | **co-refuted** |
| 26 | `BugTouchNotSpent` | `NoCrossTransportTouchConsumption` | RED | **co-refuted** |
| 27 | `BugUnscopedCancel` | `NoCrossTransportTouchConsumption` | RED | **co-refuted** |
| 28 | `BugUnscopedOtpCancel` | `NoCrossTransportTouchConsumption` | RED | **co-refuted** |
| 29 | `BugUvNotRqdIgnoresRk` | `NoAuthorizationBypass` | RED | **co-refuted** |
| 30 | `BugWarmResetReopensWindow` | `NoAuthorizationBypass` | RED | **co-refuted** |
| 31 | `BugWrongPinKeepsToken` | `NoTokenAfterInvalidation` | RED | **co-refuted** |

**Measured phase-2 fidelity:** 30/31 code-level kills; 1 unreachable by construction; 0 open gaps; 0 pending.
<!-- phase2-comutants:end -->

That last one is not a formality. `NoAccessibleSecretWithoutGate` was repaired
in an earlier revision (`pin.everSet` now retires when the gate phase deletes
`EF_PIN` over an already-emptied store — see "The `everSet` repair"), and a
loosened invariant that stops crying wolf can just as easily stop catching real
defects. The solo run is the measurement that says it did not: **454 454 states,
still red, on the same mutant as before the repair.**

One mutant was **not** caught on the first attempt, and that mattered more than
the eleven that were. `BugStopUsingKeepsPerms` ran green over 6 275 376 distinct states
because the model gave every call site one uniform guard including "the token
is in use". The code does not: `getassertion.rs:453` and `makecredential.rs:608`
test `user_verified()`, but `config.rs:245-247` and `credmgmt.rs:300` test the
MAC and the permission bits **only**. For those two the single thing standing
between a stopped or expired token and a live authorization is that
`stop_using_token` also zeroes `permissions` — `verify_token` is a MAC over
bytes that stay put and keeps succeeding. Splitting the guard in two
(`TokenGuardUv` / `TokenGuardBare`) made the mutant fall in 840 states. A model
that flatters the code proves nothing about it.

## The `viol` ghost, and the three holes an audit found in it

Three of the six invariants and half of a fourth are `"Name" \notin viol` — a
ghost set the actions themselves write into. Such an invariant is only as strong
as the completeness of those writers, and **the mutation experiment above
structurally cannot find a writer that is missing**: it tests the assignments
that exist. Every action in `Next` was therefore read against every invariant,
and each hole below is proved by taking its repair back out and watching the
mutant that should catch it come back green.

Where a property can be read out of the STATE it now is, because a structural
clause needs no cooperation from any action. Six of the pre-existing mutants no
longer depend on the ghost at all: `(upSpent /\ tok.live) => tok.perms = {}`,
`(lock.policyMism >= MismatchLimit) => lock.soft`,
`~(plat.held /\ plat.revoked /\ tok.perms # {})`,
`~(gate.ppuat /\ gate.ppuatStale)` and
`(pres.granted = "cancel") => (pres.cancelBy = pres.scope)`. What stays a ghost
is named as such in the model's comments, with its writers enumerated: the rpId
binding and the confirm half of the touch rule leave no bad *state*, only a bad
*step*, and `NoAccessibleSecretWithoutGate`'s `pcmr` clause stays deliberately —
the structural form would call the shipped fix a defect, because that fix refuses
the record rather than preventing it.

### The cancel that no wait was open for

`HostCancel` required an open wait, so the model could not raise a
`CTAPHID_CANCEL` at any other moment. The firmware can, and it matters:
`set_wait_scope` is called around the whole **dispatch** (`worker.rs:499`,
`:615`), not around the touch wait, so `Arbiter::request_cancel` (`crates/rsk-device/src/presence.rs:123-127`)
accepts a cancel during a FIDO command that never opens one — getInfo, a
capability-denied CBOR, a silent `up:false`. The shared dispatch boundary now clears the previous request's cancellation
(`crates/rsk-device/src/presence.rs:103-110`). The current request's cancellation
is retained when its wait opens; host tests cover that interval.
`HostCancelLatched` models the latch and `BugNoDropStaleCancelAtEntry`
removes the drop: **RED in 127 distinct states at depth 5**, the trace being a
CTAPHID cancel ending a CCID ceremony. Without the action the same mutant is
**GREEN over 6 580 784 states** — which is how "either owner alone carries the
property" came to be written here, and it is wrong.

### And a fourth the review found, which was not a missing writer at all

`RegisterTouched` and `AssertFinish` had `pres.granted = "confirm"` as an
enabling conjunct, not as a Guard with a Policy. A step that is merely never
*enabled* without a confirm cannot notice a build that stopped requiring one:
the review removed the presence gate from makeCredential **and** getAssertion at
once — a credential written to flash and an assertion served with no touch at
all — and every invariant stayed **GREEN over 9 658 460 states**. On a key with
no PIN and no `alwaysUv` the touch is the only authorization there is, which is
exactly what `NoAuthorizationBypass` claims to cover. `TouchGuard` /
`TouchPolicy` fix it and `BugNoTouchRequired` catches it in 121 states at
depth 5.

Worth stating plainly, because it is the point of the exercise: the audit above
read every action against every invariant and still missed this one. It was
looking for a `viol` writer that should exist and does not; this was a gate with
no writer at all, and it took an independent reviewer whose only job was to break
things.

### And the next reviewer found two more of exactly the same shape

The repair above fixed the two call sites it was found on and **left the class
open at two others**, which is the more useful result: the lesson did not
generalise by itself.

- **`authenticatorReset`'s touch.** `ResetConfirmed` had `pres.granted =
  "confirm"` as an enabling conjunct with no Policy, long after `TouchGuard` /
  `TouchPolicy` had been written for exactly this. Removing the presence gate
  from the wipe left every invariant **GREEN over 17 911 536 states** — a factory
  reset served with no touch at all. `ResetConfirmed` carries the same pair now;
  with makeCredential and getAssertion lifted out of `Next` so they cannot mask
  it, `BugNoTouchRequired` is **RED through the reset alone in 254 states**, on a
  trace whose middle step is `TouchTimeout`.
- **setPIN over an existing PIN.** `clientpin.rs:201-203` is the only thing
  standing between a stranger with physical access and their own clientPIN —
  changePIN spends a retry and verifies the old one, setPIN does not. It was
  `~pin.set`, an enabling conjunct, and removing it left everything **GREEN over
  21 393 948 states** while a token minted under the new PIN read the credential
  directory. `SetPinGuard` / `SetPinPolicy` and `BugSetPinOverExisting` close it
  in 741.

Two other things that review measured are corrections rather than defects, and
they belong here because they change what this page may claim:

- **`SeedReachable`'s `ram` disjunct is inert, and the three clauses restated in
  terms of it are inert with it.** `ram => store.seed` holds over **all 17 190 324
  states** of the tree as it stood when that was measured, because `DeviceUnlock`
  needs a live flash seed and `ResetConfirmed` drops the RAM copy before the
  flash one goes. Dropping the disjunct leaves the state set *identical* and
  flips no verdict. So the credit for closing E110 belongs to `KeepSurv`'s
  `reach` argument — which is what carries `snap.seed` past the flash delete on
  the mutant tree — together with `ResetAborts` and `DeviceUnlock`, and **not**
  to the restatement. The restatement stays because it is the faithful reading of
  `Ctx::load_keydev`, not because it does work. **And the reason it is inert is
  asserted now** rather than measured once: `RamNeverOutlivesFlashSeed` is
  `ram => store.seed`, GREEN on the whole reachable space and RED under
  `BugStateResetAfterWipe` — the size of that run is `formal/runs.toml`'s to
  publish. That is the honest resolution of
  "make it bite or drop it" — nothing available makes it bite on the shipped
  tree, because `DeviceUnlock` needs a live flash seed and `ResetConfirmed` drops
  the RAM copy first, and those two facts are exactly what the invariant pins.
  What would make it bite is the second reset path (`Fs::factory_wipe`, still
  unmodelled) if its reboot were ever separated from the wipe; on the day that
  happens this row goes red and says so, instead of the disjunct quietly starting
  to do work nobody asked it to.
- **Two of the three `ram' = FALSE` assignments are dead.** `ResetFinish`'s can
  never differ (the RAM copy is already gone by step 3) and `VolatileCleared`'s
  is unobservable while `DeviceUnlock` is ungated. Both, removed, give back the
  *identical* state graph. They are kept as statements of what the code does.

### The clause nobody owned

`Solo_*` names an **invariant**, never a clause, and that was recorded as a
limitation of the convention rather than measured. Measured now: every
reset-family mutant against every clause of
`ResetNeverWeakensSurvivingState`, one clause per configuration, at the liveness
constants.

| | `BugResetGatesFirst` | `BugBackupSealedNotAGate` | `BugStateResetAfterWipe` | `BugSeedDoesNotLead` |
|---|---|---|---|---|
| `ResetKeepsThePinGate` | **RED** 496 352, depth 16 | green 10 370 540 | green 12 512 574 | green 9 283 984 |
| `ResetKeepsTheAlwaysUvGate` | **RED** 996 729, depth 18 | green | green | green |
| `ResetKeepsTheBackupSeal` | **RED** 4 345, depth 8 | **RED** 4 314, depth 8 | **RED** 49 866, depth 11 | green |

The previous round's guess was exactly right, and the reason is in the depth
column: clause 3 falls at **depth 8** where clauses 1 and 2 need **16 and 18**,
so the search reached it first and reported it, every time, for all four
mutants. Two thirds of an invariant had **one** owner between them and the
apparatus could not say so — "caught by the invariant that names it" was true
and told you nothing about which clause was carrying the claim.

`SoloClause_*.cfg` names one clause and one mutant, and all three clauses have an
owner: RED in 983 327, 2 248 941 and 5 895 at the full constants.
`BugSeedDoesNotLead` owns none of them, which is correct — its target is
`NoUnmanageableCredential`.

### And a third round swept every action, and found two more

Three separate readers had now found the same defect five times in one session,
in a file whose own README explains it. So the question stopped being "are those
fixed" and became **"can another one be written"**. Every conjunct in both
modules was classified — Guard-with-a-Policy, structural, sequencing, or bare —
and every bare one was removed and measured. Two were real, and an independent
reviewer briefed only on the history found the same two.

- **`PgpSetPwStatus`'s `held["pw3"]`.** PUT DATA `0xC4` is the only writer of the
  status byte that makes PW1.81 valid for exactly one PSO:CDS, and it is an
  administrative write gated on PW3 (`crates/rsk-openpgp/src/putdata.rs:268-271`,
  behind the ACL at `:60-66`). The gate was one conjunct and nothing else.
  Removed, the reachable space is **bit-identical at 666 distinct states** —
  while anyone who can select the applet clears the one-shot flag and then signs
  for ever on a single PW1 VERIFY. That is `BugSigPinNotSpent`'s requirement
  taken from underneath rather than through the door it watches.
  `PwStatusGuard` / `PwStatusPolicy` close it; `BugPwStatusIgnoresAdmin` falls in
  49.

  **And it is the sharper of the two, for a reason worth naming.**
  `PgpKeyOpPolicy` is conditioned on `oneShotSig` — `held[r] /\ (r = "pw1" /\
  oneShotSig => psig)` — and `PgpSetPwStatus` is that variable's *only* writer.
  An ungated write of `oneShotSig := FALSE` therefore does not **violate** the
  Policy, it **rewrites** it. No `viol` can fire and no state count can move,
  by construction. A Policy whose own premise is attacker-writable is
  unfalsifiable no matter how many mutants are aimed at it, and the only repair
  is to gate the write.
- **`LocalCeremonyStart`'s `pres.scope = NoOwner`.** `ButtonFreeGuard` /
  `ButtonFreePolicy` were written for exactly this rule when the previous round's
  reviewer showed that dropping it from `RegisterStart` / `AssertStart` /
  `ResetStart` produced zero new states. The **fourth** site kept the raw
  conjunct. Removed, the reachable space is **bit-identical at 61 215 504
  distinct states** — that round's 3 : 2 / no-symmetry count — with ~39.7 M extra
  transitions, an OTP frame taking the button from a live on-panel flow and back,
  invisible for the same reason as the host half: `OpenWaitFor` overwrites
  `scope`, `cancelReq`, `cancelBy` and
  `granted`, so nothing is left to record who held it first.

Both are the *same* repair, at sites the previous two repairs did not reach.
That is now three rounds running in which the lesson did not generalise by being
written down, and the thing that found it every time was a reviewer whose only
job was to remove a gate and watch the run stay green.

**One conjunct was measured and is NOT a hole**, which is worth as much:
`~(gate.alwaysUv /\ ~pin.set)` on `RegisterStart` and `AssertStart`. Removed from
both, the reachable space is bit-identical **and the transition count is
unchanged** — it disables nothing at all, because `tok.live => pin.set` and
`OpGuard` therefore already implies the PIN whenever `UvRequired`. It stays,
because the Rust has it; what changed is that the fact subsuming it is
`NoLiveTokenWithoutPinRecord` now rather than a sentence. It is also what taught
the method the *generated*-column rule above.

And a third, found by the reviewer rather than by the sweep, because it is not a
conjunct at all: **the two PIN flows' revoke-before-write order was `op.step`
numbers and nothing else.** `clientpin.rs:227-231` and `:324-328` revoke the
persistent grant before the new verifier lands; swap the two writes and every
invariant stayed GREEN over 55 425 408 states. It is worse than a plain torn
window — with the *new* PIN in place, `NoAccessibleSecretWithoutGate`'s
structural clause `gate.ppuat => pin.set` is satisfied (*a* PIN is set, just not
the one that bought the grant) and `FixPpuatRequiresPin`'s consumer check agrees,
so `CmBeginViaPpuat` serves the old holder and nothing records it.
`PinVerifierLandsPolicy` is `~gate.ppuat` at the moment the verifier lands, at
both flows, and `BugPinWriteBeforeRevoke` falls in 5 296.

The setPIN twin cannot fall on its own, for the reason `BugSetPinKeepsPpuat`
needs a companion: `~pin.set /\ gate.ppuat` has been unreachable since the grant
moved to phase 1. The changePIN half is what makes the mutant fire; both sites
carry the rule because the Rust does.

### And a trap that was scanned for by hand and survived the scan

`CardReset` assigned `psig' = FALSE` in its `ELSE` branch while the action's own
trailing `UNCHANGED` also named `psig`. The conjunction is simply false unless
the new value equals the old, so the action was **disabled in every state where
PW1 stood verified under the one-shot status** — a card reset from that state was
not modelled at all, and the mutant `BugCardResetKeepsStatus` was enabled where
the shipped tree was not.

The previous round found this exact trap at `PgpSetPwStatus`, ran a hand scan for
it, and reported *"the four other hits in both modules are legitimate IF-branch
pairs"*. Four of the five were. Three independent measurements say this one was
not: an `ENABLED CardReset` probe RED at depth 4, TLC's own `-coverage` reporting
`CardReset` firing from **330 of 666** states against 666 for each of its
siblings, and 666 − 330 = **336**, exactly the transition delta the repair adds.

A hand scan is not a guard. `tla-lint.py` is.

### The other two holes

`upSpent` — a user-presence test has been spent — had exactly **one** reader,
`ConfigPolicy`, so the model saw CTAP 2.1 §6.5.5.7 only through the advisory
that named authenticatorConfig. `BugConsumeKeepsMcGa` is the narrow fix somebody
could have written instead, and a second assertion then rides the touch the
first one collected: **GREEN over 9 087 628 states** before the structural
clause, RED in 4 823 after.

And four sibling call sites disagreed about which name they wrote —
makeCredential and getAssertion both, authenticatorConfig only
`NoAuthorizationBypass`, the two credentialManagement sites only
`NoTokenAfterInvalidation` — so a `Solo_*` run coming back green meant either
"not violated" or "violated under the other name". One `TokenBypass` recorder
serves all four now. Measured with `ConfigOp` lifted out of `Next` so it cannot
mask the pair: **GREEN over 11 088 688 states** with the old recorders, RED in
1 489 with the shared one.

## Findings on the tree as it stands — both are FIXED

`Shipped.cfg` is **green**. The two findings below were produced by this model
and closed in `a430f2d` (0x08BF) and `32b9fa3` (0x08C0); each is kept as a
`Historical_*.cfg` — a configuration running something the tree no longer
ships, here exactly that fix taken back out — so the counterexample stays
reproducible and the fix stays demonstrably load-bearing.

The boot pair is in the family on that same rule rather than as a finding of
this section, and it is a pair because an order needs two arms to be an order:
`Historical_BootWriteThenRearm.cfg` runs the write-then-re-arm order the tree
shipped until the re-arm was moved ahead of the write, and is **RED** on
`MarkerNeverLies`; `Historical_BootRearmThenWrite.cfg` runs the re-arm-first
order that replaced it, and is **GREEN** over its whole space. What the RED row
may be quoted for is its verdict, its invariant and the shape of its
counterexample — the marker standing over a copy the write superseded, after the
worker that owed the re-arm is gone. Not a size: it halts at the first
violation, and `floors.txt` records what that costs.


`Shipped.cfg` (every switch off) is **RED**, and that is the result, not a
broken model. Both findings are one class: **the two-phase wipe controls the
order *between* phases but nothing controls the order *within* a phase.**
`sweep` batches whatever `for_each_key` yields, and `fs.rs:442-445` documents
that walk as log-structured *store* order, not FID order; each `force_delete`
is its own flash write, so a power cut can land between any two of them.

Both are reachable independently — `Shipped_OnlyFinding1.cfg` and
`Shipped_OnlyFinding2.cfg` each disable the other's proposed fix.

### Finding 1 — a torn phase 1 can strand an unmanageable credential

`NoUnmanageableCredential`, 72 128 distinct states, depth 13. Register a credential;
start `authenticatorReset`; the touch lands; phase 1 deletes the `EF_RP` entry
first; power is cut. The device reboots with `EF_CRED` live, `EF_RP` gone and
the seed still present — a usable discoverable passkey that `enumerateRPs` and
the trusted-display Passkeys view cannot list (both walk `EF_RP`) and that
`enumerateCredentials` therefore cannot reach to delete, while `getAssertion`
(which scans `EF_CRED`) authenticates with it happily. That is precisely the
state `credential.rs:872-879` orders registration to avoid and that audit
run-35 recorded as one that "never self-heals" — reached here from the *other*
direction, the wipe rather than the write.

Severity **LOW**: it needs a power cut inside a touch-gated factory reset, it
discloses nothing, and re-running the reset clears it (`EF_CRED` is in the
phase-1 predicate). Modelled fix `FixSweepDropsCredsBeforeRpEntries`: order
phase 1 so no `EF_RP` entry is dropped while a credential is live. **Not the fix
that shipped** — see the status section below.

### Finding 2 — a torn phase 2 can strand a persistent grant on a PIN-less key

`NoAccessibleSecretWithoutGate`, 102 523 distinct states, depth 14. Set a PIN, take a
`pcmr` grant (`EF_PAUTHTOKEN`), start a reset; phase 2 deletes `EF_PIN` and
power is cut before `EF_PAUTHTOKEN`. `authorize_cm` consults the persistent
grant **first** and returns `Ok` with no PIN check at all
(`credmgmt.rs:262-264`), so the old grant holder can still drive
`getCredsMetadata` / `enumerateRPsBegin` / `enumerateCredsBegin` against
whatever the owner registers next. The "registers next" half needs a seed, and
before `BootEnsuresSeed` the model could not reach it — the finding was real but
**understated** by the abstraction the review caught.

`clientpin.rs:227-231` already names this exact torn state — but the defence it
installs (`clear_ppuat` on set-PIN) only closes the exit where the user
establishes a PIN again. The exit where the user simply carries on with a
PIN-less, touch-only key is open. `deleteCredential` and
`updateUserInformation` are **not** affected: they call `verify_cm_token`
directly rather than `authorize_cm`, so the grant does not authorize writes.

Severity **LOW**: it needs a prior `pcmr` grant, a power cut at a specific
point, and the user never re-setting a PIN; the exposure is the credential
directory (rp ids, credential ids, user names), not keys or assertions.
Modelled fix `FixPpuatRequiresPin`: refuse a persistent grant when `EF_PIN` is
absent — one owner, one line, at `authorized_by_ppuat`. **This is the fix that
shipped**, verbatim.

### Both are fixed in the tree now — one of them differently

Landed after this model was written: **Finding 2** at bcdDevice `0x08C0`, by exactly
the modelled `FixPpuatRequiresPin` — `authorized_by_ppuat` refuses when `EF_PIN` is
absent. **Finding 1** at `0x08BF`, but *not* by `FixSweepDropsCredsBeforeRpEntries`:
the maintainer's fix deletes the seed (`EF_KEY_DEV`, and `EF_KEY_DEV_ENC` for a
soft-locked device) in its own write ahead of both sweep phases, so the strand still
happens and the survivor no longer decrypts. `Fs::factory_wipe` took the same lead
phase in the same commit.

**Both have been re-run, and both counterexamples are gone.** `Shipped.cfg` — the
tree, no proposed fixes, no switches — is exhaustively GREEN over 6 664 764
distinct states at depth 49. Each fix taken back out on its own brings its own
counterexample straight back (`Historical_E76.cfg`, `Historical_E77.cfg`), which
is what says the fixes are load-bearing rather than incidental.

Finding 2 needed a config flip: `FixPpuatRequiresPin` is ON everywhere now,
because it is the tree. Finding 1 needed a model change, and it is the one the
note above asked for. `NoUnmanageableCredential` asked for *prevention*; the
shipped mitigation delivers *unopenability*; and `store.cred` meant "a record
exists". It means **"a record that still opens"** now — justified by the fix's own
verified premise, that every credential box, rpId box and `EF_RP` domain hangs
off the seed and `credential_load` / `for_each_rp` are the chokepoints every
reader goes through. `SeedLeadsTheWipe` is the ordering rule that no other delete
may precede the seed's, and `BugSeedDoesNotLead` is the tree before 0x08BF.

One thing the re-run turned up is **still** unfixed, and is recorded rather than
closed: **the model has one reset path.** `Fs::factory_wipe` — the Management
RESET and the on-screen factory reset — is a second producer of the state
`NoUnmanageableCredential` forbids, and it took the same `first` predicate in the
same commit. It is unmodelled here and in `RSKeyStore`'s map alike — and it has
an owner now rather than only a record: the maintainer, as stage-2's second reset
producer, after the verdict-registry protection it depends on. What is closed is
the seam above it, where the wrapper used to be free to report a refused wipe as
a completed one.

### The blindness that regression exposed — closed

The second one *was* the sharpest result this model had produced about itself:
**it could not have caught the regression that fix's own review caught.**
`Ctx::load_keydev` prefers the in-RAM `state.keydev_dec`
(`crates/rsk-fido/src/lib.rs:107-116`), so
with the flash seed always deleted first a *failed* sweep would have left the
power cycle running on a seed nothing stores — `BACKUP_EXPORT` included — which
is why `ctx.state.reset()` moved ahead of the flash work (`reset.rs:104-107`).

Both halves of the blindness are now modelled, and each had to be closed
separately:

- **The RAM copy.** `ram` is `state.keydev_dec` (`state.rs:391-393`);
  `SeedReachable == store.seed \/ ram` is what "the owner's seed is still
  reachable" means; `DeviceUnlock` is the vendor `UNLOCK` (`vendor.rs:590-619`)
  that is its only door. `KeepOpen` / `KeepSurv` move the wipe's own claim — that
  what a tear leaves behind is undecryptable — from the flash delete to the
  moment the **last** copy dies.
- **The failed sweep.** `ResetAborts` is any `?` in `reset.rs:71-72, 116-128` returning
  `Err`: the command answers with an error and the device **keeps running**, no
  boot, no `ensure_seed`, RAM intact. Every other tear in the model goes through
  `PowerCut` / `WarmReset`, which clear RAM on the way past — which is precisely
  why the RAM copy was unobservable without this action.

`BugStateResetAfterWipe` is the regression, and it is **RED on
`ResetNeverWeakensSurvivingState` in 38 880 distinct states at depth 11**: seal
the backup window, unlock the device so the seed is in RAM, start the reset, let
the flash seed go, let phase 2 take `EF_BACKUP_SEALED`, then abort. The one-time
`BACKUP_EXPORT` window is re-opened over a seed the device can still reach.

Each new action is load-bearing, measured one at a time against that mutant:
lift `ResetAborts` out of `Next` and it is **GREEN over 13 443 648 distinct
states**; lift `DeviceUnlock` out instead and it is **GREEN over 10 330 542**.
Round two's "no, in two independent ways" was exact.

## Results

<!-- run-count-results-table:start -->
<!-- Generated by scripts/run_count_gate.py --write; do not edit. -->
| Configuration | Verdict | States generated | Distinct | Depth | Wall |
|---|---|---|---|---|---|
| `Shipped.cfg` — the tree as it stands, `SYMMETRY` on, firmware constants | **GREEN** | 1 401 505 939 | 108 618 956 | 58 | 3186 s |
| `AlwaysUv.cfg` — AS-AUTH-2's other arm: the build that ships it | **GREEN** | 385 191 607 | 31 451 172 | 51 | 764 s |
| `PermWide.cfg` — `WidePerms`'s other arm: all sixteen permission subsets | **GREEN** | 497 332 297 | 29 185 896 | 45 | 874 s |
| 2 × `PermWideMut_*.cfg` — and what says that arm's observers can fail | all 2 RED | 4 016 – 211 634 | 1 290 – 24 221 | 7 – 9 | 1 s – 2 s |
| `ForceChange.cfg` — `ForceChangeModelled`'s other arm: EF_MINPINLEN[1], the forced-PIN-change gate | **GREEN** | 156 123 019 | 14 853 324 | 46 | 267 s |
| `Historical_E76.cfg` — the seed-lead taken back out | **GREEN** | 1 401 567 499 | 108 618 956 | 58 | 3088 s |
| `Historical_E77.cfg` — the grant back in phase 2 **and** the consumer fix out | `RED: NoAccessibleSecretWithoutGate` | 2 459 059 | 268 290 | 13 | 7 s |
| 31 × `Mut_*.cfg` — mutant against the whole invariant set | all 31 RED | 89 – 4 656 625 | 40 – 489 330 | 4 – 14 | 0 s – 11 s |
| 34 × `Solo_*.cfg` — the same mutants against their **own** target only | all 34 RED | 89 – 6 216 765 | 40 – 661 043 | 4 – 15 | 0 s – 14 s |
| 3 × `SoloClause_*.cfg` — and against **one clause** of it | all 3 RED | 28 748 – 29 219 671 | 6 433 – 2 789 769 | 8 – 18 | 2 s – 59 s |
| `Fairness.cfg` — `ENABLED OpAdvances => ~Idle`, at the liveness constants | **GREEN** | 151 264 817 | 14 514 424 | 46 | 233 s |
| `FairMut_*.cfg` — E160 verbatim | `RED: OpAdvancesIsOneActivity` | 73 | 40 | 4 | 1 s |
| `Seams.cfg` — the second module: the applet seams | **GREEN** | 6 349 | 422 | 11 | 1 s |
| 52 × `SeamMut_*.cfg` / `SeamSolo_*.cfg` | all 52 RED | — | — | — | 0 s – 1 s |
| `Store.cfg` — the third module: the flash layer | **GREEN** | 4 185 | 364 | 6 | 1 s |
| 19 × `StoreMut_*.cfg` / `StoreSolo_*.cfg` | all 19 RED | 55 – 221 | 24 – 77 | 3 – 4 | 0 s – 1 s |
| `StoreInduction.cfg` — `IndInv /\ Next => IndInv'`, the probe that found one | **GREEN** | 12 460 | 1 000 | 1 | 1 s |
| `StoreInductionMut_*.cfg` — what says that probe can go red | `RED: NoRecordLostToMetaWrite` | 1 499 | 1 002 | 2 | 1 s |
| `Lattice.cfg` — the fourth module: the retry/recovery lattice | **GREEN** | 629 541 | 24 920 | 17 | 1 s |
| 26 × `LatMut_*.cfg` / `LatSolo_*.cfg` | all 26 RED | 2 – 835 | 2 – 205 | 2 – 5 | 0 s – 1 s |
| `LatInduction.cfg` — `IndInv /\ Next => IndInv'`, the probe that found NOTHING | **GREEN** | 2 100 000 | 70 000 | 1 | 3 s |
| `LatInductionMut_*.cfg` — what says that probe can go red | `RED: WrongAttemptIsCharged` | 99 714 | 70 002 | 2 | 2 s |
| `Policies.cfg` — all four applets' stateful operation policies | **GREEN** | 83 888 029 | 3 048 516 | 31 | 52 s |
| 22 × `PolicyMut_*.cfg` / `PolicySolo_*.cfg` | all 22 RED | 39 – 12 432 | 16 – 1 716 | 3 – 6 | 0 s – 1 s |
| `Admin.cfg` — the fifth module: the administrative surface | **GREEN** | 101 | 8 | 3 | 1 s |
| 8 × `AdminMut_*.cfg` / `AdminSolo_*.cfg` | all 8 RED | 2 – 99 | 2 – 10 | 2 – 3 | 0 s – 1 s |
| `Display.cfg` — the sixth module: the trusted-display ceremony | **GREEN** | 15 | 5 | 3 | 1 s |
| 6 × `DispMut_*.cfg` / `DispSolo_*.cfg` | all 6 RED | 12 – 15 | 6 | 3 – 4 | 0 s – 1 s |
| 2 × `Boot.cfg` / `BootCarry.cfg` — the seventh module, and its open hardware assumption's other arm | all 2 **GREEN** | 67 – 77 | 18 – 24 | 5 | 1 s |
| 9 × `BootMut_*.cfg` / `BootSolo_*.cfg` / `BootCarryMut_*.cfg` | all 9 RED | 2 – 60 | 2 – 26 | 2 – 5 | 0 s – 1 s |
| `BootInduction.cfg` — `IndInv /\ Next => IndInv'` from ANY admitted state | **GREEN** | 180 | 48 | 1 | 1 s |
| `BootInductionMut_*.cfg` | `RED: MarkerNeverLies` | 101 | 50 | 2 | 0 s |
| 2 × `Historical_Boot*.cfg` — the write/re-arm order the tree ships, and the one it does not | 1 GREEN, 1 RED | 31 – 141 | 16 – 38 | 4 – 7 | 0 s – 1 s |
| `Transport.cfg` — the eighth module: the CTAPHID reassembler | **GREEN** | 127 | 13 | 4 | 0 s |
| 6 × `TransMut_*.cfg` / `TransSolo_*.cfg` | all 6 RED | 28 – 45 | 8 – 11 | 3 – 4 | 0 s – 1 s |
| 2 × `TraceSeams.cfg` / `TraceSeamsBad.cfg` — phase 4: a recorded session replayed, and one the model must refuse | 1 GREEN, 1 RED | 2 – 15 | 2 – 14 | 2 – 14 | 0 s – 1 s |
| `TraceSecurity.cfg` — raw C-state --beta--> B and alpha == gamma(B) | **GREEN** | 78 | 76 | 76 | 0 s |
| 8 × `TraceSecurityBad*.cfg` — the shifts the replay must refuse, one control among them | 1 GREEN, 7 RED | 11 – 78 | 10 – 76 | 10 – 76 | 0 s – 1 s |
| 4 × `TokenGate*.cfg` — tier A's requirement half, its oracle, their disagreement, and one forbidden edge | 2 GREEN, 2 RED | — | — | — | 1 s |
| 4 × `TokenRefinement*.cfg` — phase 5: native B -> A state refinement | 2 GREEN, 2 RED | 2 – 48 737 609 | 2 – 4 611 484 | 2 – 44 | 1 s – 316 s |
| `Liveness.cfg` — the three temporal properties, at the heap `floors.txt` gives it | **GREEN** | 151 264 817 | 14 514 424 | 46 | 3172 s |
| 3 × `LiveMut_*.cfg` — one mutant per property | all 3 RED | 456 250 – 552 601 | 70 527 – 83 858 | — | 4 s – 5 s |
<!-- run-count-results-table:end -->

Every named baseline above, plus `Fairness.cfg` and `Liveness.cfg`, is an exhaustive
search and its count is reproducible; every RED row stops at the first
counterexample, so its count is **worker-scheduling dependent** and moves between
runs of the identical command. The verdict and the invariant are the result; the
count says how deep TLC had to go, roughly.

**"Exhaustive" is a fingerprint claim, and the estimate moves with the count.**
TLC hashes states, so at the end of `Shipped.cfg` it prints its own odds of
having missed one: **`.0038` optimistic, `4.2E-5` off the actual fingerprints**
at 77 563 872 distinct (2026-08-26), and **`.0076` and `7.7E-4`** at
108 618 956 after `c92bfb3`. The optimistic figure is a closed form in
the count, so it rises with the model by construction; the empirical one does
not even repeat — two runs of the identical configuration, same 77 563 872
distinct, reported `.0014` and `4.2E-5`. Nothing in this tree compares either
and no floor reads them. They are recorded so the word above stays a measurement,
and so the next widening asks whether the default fingerprint set is still the
right instrument rather than assuming it.

TLC's reported *depth* is worker-dependent on a GREEN exhaustive row too — it is
the deepest BFS level the workers opened, which overshoots the graph's diameter
by one whenever a worker starts the next level before the last one drains. Only
`WORKERS=1` reports the diameter, and **the Depth column above is not that** — it
is what the recorded run reported at the default two workers, because the whole
table is that run. Measured on `Store.cfg`: 6 at one worker over six runs, 6 or 7
at the default two over thirteen, 7 at four and at eight; `Admin.cfg`,
`Display.cfg` and `Transport.cfg` move the same way. Nothing compares this column
to anything — `run-tlc.sh` holds only `distinct` against `floors.txt` — so measure
the diameter by hand with `WORKERS=1 ./run-tlc.sh <cfg>` rather than reading it
out of that column.

<!-- run-count-tlc-measured:start -->
<!-- Generated by scripts/run_count_gate.py --write; do not edit. -->
**Every row above is from one run on 2026-10-09**: `./run-tlc.sh safety` and
then `./run-tlc.sh liveness`, which is what `all` does, on an Apple M5 Pro (18
cores) at the default `WORKERS=2` and whatever heap `floors.txt` gives each
configuration. 262 safety rows in **9469 s** and 4 liveness rows in **3185 s**;
27 GREEN, 239 RED, and not one row missed what `floors.txt` requires of it —
which is what makes the command exit 0 rather than merely finish.
<!-- run-count-tlc-measured:end -->

That paragraph is written from `formal/runs.toml`, which holds the runner's own
matrix for each tier, and `scripts/run_count_gate.py` refuses it if the matrix
no longer covers the tier as `run-tlc.sh --tiers` lists it. Every column of the
table above comes out of the same file, Depth included — which is what the
paragraph below is about, because that column is now a two-worker reading and not
the graph's diameter. The table holds only what that run produced, so the 4 GB
`Liveness.cfg` OOM is no longer a row in it — it is the older observation it
always was, and the Liveness section below is where it is kept. `Shipped.cfg`'s state count was **bit-identical across
the whole Guard/Policy round** — every pair, structural invariant, clause name
and recorder it added removed and added exactly zero states, and 539 s, 1285 s
and 2034 s are three readings of searches that were the same size or, for the
last, deliberately not: the token-less registration is the first change since
that took the count off 48 679 968.

The green row is **9× the state space this model carried two rounds ago and 15×
the wall clock**, and both the growth and the one shrink are fidelity. `ram` and
`ResetAborts` took it from 6 664 764 to 17 190 324; the panel, the OTP owner and
the on-panel PIN door took it to 79 985 500 — `LocalPinOk` refilling the
persistent retry budget without clearing the RAM soft lock is the expensive one,
because it makes `(retries, lock)` pairs reachable that were not, and it is a
state the device really is in.

Then it went **down** to 61 215 504, by 23%, while gaining four Policies. (Every
count in this section and the two experiments above it was taken at the old
3 : 2 constants with no symmetry, which is why they do not match the Results
table.) Two
fidelity repairs did that: `ctx.state.reset()` modelled in full rather than only
its `keydev_dec` half, and `makeCredential` requiring the seed as `getAssertion`
already did. Every state they removed was one the firmware cannot be in — the
same shape as the boot-time `ensure_seed` repair two revisions ago, and the
second time on this model that being *more* faithful has made it *smaller*.

Constants: `RPs = {r1,r2}`, `Channels = {c1,c2}`, **`MaxRetries = 8`,
`MismatchLimit = 3`** — the firmware's own `MAX_PIN_RETRIES` and
`PIN_MISMATCH_LIMIT` (`consts.rs:371,375`) — `MaxClock = 1`, `ResetWindow = 0`.

They used to be 3 : 2, and the reduction was the largest standing question on
this page. `SYMMETRY` is what answered it. Relying parties and channels are
interchangeable — no action, invariant or initial state names one — so TLC may
quotient by `Permutations`, and doing so takes the reduced-constant run from
61 215 504 distinct to 25 829 584, and the firmware's real constants then cost
48 679 968 at depth 55 — fewer than the 61 215 504 the reduced scope explored
before. **That headline no longer holds, and the reason is an action rather than
a constant.** The token-less non-discoverable registration took the same
configuration to 77 563 872 at depth 58, past the 61 215 504 the comparison
was made against; the two quotient figures above are the pre-widening reading
and were NOT re-measured, so what stands is the mechanism — symmetry is what
buys the real constants — and not the margin. All thirty-two mutant and
historical configurations stay RED on their own invariant. Symmetry is applied
to the safety configurations only: TLC's
liveness check is not sound under it, so `Liveness*` and `Fairness*` keep their
own smaller constants and no symmetry. The floor did not move then, and being
stricter than the "near a third" rule read as the safe direction to be wrong in
— which is how a ratchet goes slack without anyone deciding to loosen it.
20 000 000 was a third of the 61 215 504 it had been set against, and against the
count above it had drifted to a quarter; it was re-derived to 25 854 624 from
the recorded run. The grant record that any boot may mint (`c92bfb3`) then took
the configuration to **108 618 956 at depth 58** and that floor back to a
quarter of it, and it is 36 206 318 now — a third of the recorded run again.

### What the review's repairs cost

The model got **3.3× bigger and 3.4× slower**, and one repair made it *smaller*
because the states it removed were states the firmware can never be in. Each row
is a `ShippedFixed.cfg` run with everything above it applied.

| Change | Distinct | Wall |
|---|---|---|
| as reviewed | 4 041 344 | 46 s |
| `+ BootEnsuresSeed` (D1 fidelity) alone | — | **RED** `NoAccessibleSecretWithoutGate` at 248 049 |
| `+` the `everSet` repair (D1 invariant) | 2 654 832 | 28 s |
| `+ ConfigOp` loses `/\ pin.set` (D2) | 2 654 832 | 30 s |
| `+ deleteCredential` (D3) | 2 861 128 | 34 s |
| `+ EF_BACKUP_SEALED` + `BackupFinalize` + 2 snapshot fields (D3) | **13 232 120** | 154 s |

Two of those numbers are worth more than the rest. **The D2 row is
bit-identical** — the `pin.set` conjunct removed exactly zero states, so it was
inert as well as unfaithful; it is gone because a model whose selling point is
that its guards are what the Rust tests may not carry a guard the Rust does not
have. And **the D1 rows fell by a third**: modelling a boot that regenerates the
seed *deleted* 1.4 M states, all of them states in which a device sat
permanently seedless — which the firmware cannot do. A model can be too big for
the wrong reason.

**The dead-action check is the vacuity question**, and it is the same one
`kani::cover!` answers on the Kani side: a transition that never fires makes
every clause guarding it free. It is `COVERAGE=1 ./run-tlc.sh <cfg>` now, and
it refuses on a zero — see "the dead-action check" above; the seam module fires
**21 of 21**. The FIDO module is swept too, at the size it has now rather than
at the 41 actions an earlier revision measured: **`Init` and all 53 actions fire**
(2026-08-26, below). The reason it matters is not hypothetical — `-coverage` is
what pinned `CardReset` firing from 330 of 666 states against 666 for each of its
siblings, which is the pinned trap seen from the other side.

## The trusted display — a wait owner and a fourth PIN door

The panel was absent from this model entirely, and it carries the project's
strongest security promise. Two settled findings are exactly the cross-surface
authorization claims this model shape exists to express, so those two are what
got modelled — not the panel's screens, its device PIN record, or its build.

**E45 — the panel owns the session.** `WAIT_SCOPE` is one byte carrying two
different states: "no host request is in flight" and "an on-panel flow owns the
button", both `SCOPE_NONE` (`crates/rsk-device/src/presence.rs:25-26`). The
model used to have one value for both, which left the panel unable to own a
ceremony at all — so a physical hold spent on an on-panel flow was invisible to
the one-hold-one-ceremony rule, and E45's ruling had nothing to be true of.
`Panel` is a distinct owner here, `SCOPE_OTP` is a third
(`firmware/src/worker.rs:750-752`), and `request_cancel`'s single `if`
(`crates/rsk-device/src/presence.rs:123-127`) is what refuses a host cancel
against any of them. `BugPanelCancelable` loosens exactly the panel half of that
test — the narrow mistake somebody could make while keeping the CCID half — and
falls in 238 states.

**E66 — the on-panel PIN pad is a fourth PIN door.** `local_pin_gate`
(`crates/rsk-display/src/gates.rs:117-206`) spends the **same** persistent
`EF_PIN` retry counter the wire path spends, because
`spend_and_verify_local_pin` is `spend_and_verify_pin_at(EF_PIN, ..)`
(`crates/rsk-fido/src/clientpin.rs:1217-1223`). A clientPIN refused there is
changePIN's failed old-PIN check performed locally, so it must end the host's
outstanding grant exactly as `clientpin.rs:860` does. `ends_host_token`
(`crates/rsk-display/src/gates.rs:142-149`) is the Rust's own test and it is
deliberately narrow twice over: the FIDO scope only, and only with budget left,
because a `Blocked` verdict at zero was turned away before any compare.
`BugLocalPinKeepsToken` is the door that does not close: 1 604 states.

What the pad does **not** do is go through the CTAP session at all — no ECDH
regeneration, no RAM 3-strikes lock, no journal
(`crates/rsk-fido/src/clientpin.rs:1211-1215`) — so `LocalPinWrong` is not a
`PinAttempt` here either. The persistent 8-try counter is the whole gate, and a
host-soft-locked device still takes PIN entry at the pad, which is the
documented recovery.

**`SCOPE_OTP` needed its own mutant, not a share of `BugUnscopedCancel`.**
`cancel_otp_wait` (`crates/rsk-device/src/presence.rs:131-142`) is a **second
writer of the same `cancel_requested` AtomicBool** the CTAPHID door writes; the
only thing keeping the two apart is its own scope test, in a different function.
`BugUnscopedOtpCancel` removes that one: 237 states.

Three things are **not** modelled and are named rather than implied. The device
PIN (`EF_DEVICE_PIN`) is a separate flash record with its own persistent retry
budget, and it gates two surfaces rather than one: on-panel flows that are
irreversible (a factory reset and the BOOTSEL drop reveal nothing), and — over
USB — the PIN half of `vendor::pin_gate`, which is the second factor on
`BACKUP_EXPORT`, `ATT_IMPORT`/`ATT_CLEAR`, the audit commands and `CONFIG_WRITE`.
None of that is here, and `assurance/platform.toml` PLAT-MODEL-011 is the scope
obligation that says so where a gate can read it. The
display **build** is not modelled either — `presence.shows_confirm()` stays
FALSE, so the reset window still applies where a display build bypasses it
(`reset.rs:37`), and `ButtonWait`'s `spent` latch stays where that build
compiles it out (`firmware/src/presence.rs:103-110`) in favour of the panel's own
release debounce. `OpenWaitFor` abstracts the shared dispatch-scope clear for
button and display builds. `BugNoDropStaleCancelAtEntry` removes that boundary
clear; current-request cancellation before wait entry is a host-test obligation.

## The second module — `RSKeyAppletSeams.tla`

`RSKeySecurityState.tla` is all FIDO. The applets' own security statuses —
PIV's PIN / PUK / management key and its `pin_fresh`, OpenPGP's PW1 / PW2 / PW3,
OATH's access code and OTP PIN — live in `RSKeyAppletSeams.tla`, and it models
**the seams only**: who holds which status, and what ends it. None of the three
command sets is in it, because the defects have not been in the command sets.

### Why a second module and not more variables in the first

Because the two state machines share no variable, and that is measured rather
than assumed. The CCID side owns a `Dispatcher` and the only instances of
openpgp / oath / piv / otp / management / rescue / vendor
(`crates/rsk-device/src/ccid.rs:104-122`); the CTAPHID side owns a **separate**
`Dispatcher` whose applet array is literally one element, its own `VendorApplet`
(`crates/rsk-device/src/ctap.rs:217-221`). PIV, OpenPGP and OATH are not
reachable over CTAPHID at all, so no status can be established on one transport
and honoured on the other. A product of the two models would multiply 17 M
states by this one's 205 and buy exactly zero new interleavings. What they do
share — one flash, one button — appears here as events (`FactoryWipe`,
`PowerCycle`), and that is stated in the module as the abstraction it is.

### What it asserts

| Invariant | What it asserts | The Rust that owns it |
|---|---|---|
| `NoStatusOutsideItsSelection` | An applet holds a security status only while it is the **selected** applet. Structural — it reads straight out of the state | `crates/rsk-sdk/src/applet.rs:444-464` (the one place that decides what a selection does to the applet that was current) · `crates/rsk-piv/src/lib.rs:212-227` · `crates/rsk-openpgp/src/pin.rs:83-85` · `crates/rsk-oath/src/lib.rs:1298-1317` · `crates/rsk-device/src/ccid.rs:403-418` (the ICC power transition) |
| `NoStatusAfterARefusedAuth` | A reference whose authentication was just refused is not authenticated | `crates/rsk-piv/src/lib.rs:195-198` · `crates/rsk-openpgp/src/pin.rs:209-221` · `crates/rsk-oath/src/lib.rs:1201-1202` |
| `NoKeyOpOnTheAdminStatus` | No key operation runs on a status its own specification does not name | `crates/rsk-openpgp/src/pso.rs:86-98` · `crates/rsk-openpgp/src/internalaut.rs:45-48` · `crates/rsk-piv/src/auth.rs:57-65`, `:113-117` |
| `ReselectPreservesAccessStatus` | A re-SELECT of the same AID changes no access status but OATH's OTP PIN. **A conformance claim, labelled as one** | `crates/rsk-piv/src/lib.rs:386-389` · `crates/rsk-openpgp/src/lib.rs:358-361` · `crates/rsk-oath/src/lib.rs:1351` |
| `AccessCodeRemovalNeedsTheCode` | Removing the OATH access code needs the validated status the code bought. **A step rule — its violation produces exactly the exempt code-less state, so no state predicate can see it** | `crates/rsk-oath/src/lib.rs:370-372` (the shared gate) · `:379-391` (the removal path) |

The fourth one points the other way from the first three and that is why it is
separate: `637ed98` **widened** the authentication window, so no safety
invariant here can see it, and without a property of its own the switch that
rebuilds the pre-`637ed98` tree would be a mutant nothing catches. Its authority
is SP 800-73-4 pt 2 §3.1.1 (a `shall`), OpenPGP 3.4.1 §4.2, and a YubiKey 5.7.4
measured keeping every status through a re-SELECT on both applets; a 5.8.0 keeps
OATH's VALIDATE the same way.

### What a refused authentication costs — three applets, three rules

**There is no single cross-applet rule, and writing one would make the shipped
tree red for two deliberate reasons.** That is the answer, and it is not a
shrug: each applet's rule has an authority, and each is now falsifiable in the
direction it actually goes.

| Command | What a refusal costs | The authority | The mutant |
|---|---|---|---|
| PIV `VERIFY` | `has_pin` **and** `pin_fresh` (`crates/rsk-piv/src/lib.rs:195-198` is the only writer of either) | the applet's own session discipline | `NoStatusAfterARefusedAuth` |
| PIV `CHANGE REFERENCE DATA` / `RESET RETRY COUNTER` | **nothing** — it takes no `&mut Session` at all (`crates/rsk-piv/src/lib.rs:556-595`) | SP 800-73-4 pt 2 §3.2.2/§3.2.3, plus a measured YubiKey 5.7.4 | `BugPivChangeResetsStatus`, RED in 46 |
| OpenPGP `VERIFY` / `CHANGE` | exactly the **addressed** reference, keyed on the FID compared rather than on P2 (`crates/rsk-openpgp/src/pin.rs:209-221`, `:289-291`) | OpenPGP 3.4.1, and the `RESET RETRY COUNTER` case that compares `EF_RC` while passing `p2 = 0x81` | `NoStatusAfterARefusedAuth` |
| OATH OTP-PIN `CHANGE` | **both** flags (`crates/rsk-oath/src/lib.rs:1201-1202`) | `aa47867` — before it the whole retry budget could be burned through the door that did not close | `BugFailedChangeKeepsStatus` |
| OATH access-code `VALIDATE` | **nothing** — the standing unlock survives (`crates/rsk-oath/src/lib.rs:600-602`) | a MAC challenge-response has no retry counter for a refusal to protect; a YubiKey 5.7.4 measured keeping it from a genuinely locked applet | `BugRefusedValidateDropsUnlock`, RED in 46 |

So `NoStatusAfterARefusedAuth` is keyed on the reference the model's own actions
report as refused, and the two exempt actions deliberately report nothing —
while `ExemptRefusalPreservesStatus` is the other half, with those same two as
its only writers. Both directions of the OATH recorder are separated on purpose:
granting on a refusal is the safety defect, dropping the unlock is the
conformance one, and one recorder for both would have made the verdict ambiguous
the way four sibling call sites once made `NoAuthorizationBypass`'s.

`PivChangeRefused` used to be `UNCHANGED vars` — a stutter step, which
`[][Next]_vars` admits anyway, so the action was indistinguishable from not
existing and the exemption it stood for was a comment with an action's name on
it.

| Mutation switch | Rebuilds | Target invariant | Caught in |
|---|---|---|---|
| `BugSelectKeepsOtherApplet` | `crates/rsk-sdk/src/applet.rs:450-454` — the `deselect` a select of a *different* AID runs | `NoStatusOutsideItsSelection` | 27 states |
| `BugReselectResetsStatus` | `637ed98` taken back out: PIV, OpenPGP and OATH's VALIDATE resetting on every select | `ReselectPreservesAccessStatus` | 42 states |
| `BugCardResetKeepsStatus` | `crates/rsk-device/src/ccid.rs:403-418` — the ICC power transition | `NoStatusOutsideItsSelection` | 29 states |
| `BugAdminOpensKeyOps` | `e5da38b` taken back out: PW3 standing in for PW1/PW2 | `NoKeyOpOnTheAdminStatus` | 67 states |
| `BugFailedChangeKeepsStatus` | `aa47867` taken back out: a refused OTP-PIN change that leaves the safe open | `NoStatusAfterARefusedAuth` | 74 states |
| `BugPinFreshNotSpent` | `crates/rsk-piv/src/auth.rs:113-117` — one VERIFY, one key operation | `NoKeyOpOnTheAdminStatus` | 45 states |
| `BugPinFreshOutlivesPin` | the selection clamp removed, so `pin_fresh` survives after `has_pin` is cleared | `NoKeyOpOnTheAdminStatus` | 42 states |
| `BugSigPinNotSpent` | `crates/rsk-openpgp/src/keys.rs:473-488` — the same shape one applet over, PW1 valid for one PSO:CDS | `NoKeyOpOnTheAdminStatus` | 212 states |
| `BugUserStatusOpensAdmin` | a *user* status opening the admin surface — the converse `BugAdminOpensKeyOps` cannot express | `NoKeyOpOnTheAdminStatus` | 48 states |
| `BugRefusedValidateGrants` | a refused OATH access-code `VALIDATE` that grants the unlock | `NoStatusAfterARefusedAuth` | 73 states |
| `BugPwStatusIgnoresAdmin` | a *user* status writing the PW status byte — PUT DATA `0xC4` is PW3's (`crates/rsk-openpgp/src/putdata.rs:268-271`, and the ACL one layer up at `:60-66`) | `NoKeyOpOnTheAdminStatus` | 49 states |
| `BugPivChangeResetsStatus` | PIV's refused `CHANGE REFERENCE DATA` clearing the standing status | `ExemptRefusalPreservesStatus` | 46 states |
| `BugRefusedValidateDropsUnlock` | a refused OATH access-code `VALIDATE` dropping the standing unlock | `ExemptRefusalPreservesStatus` | 46 states |
| `BugRemoveCodeUnvalidated` | the access-code removal (`73 00`) reached without the validated status (`crates/rsk-oath/src/lib.rs:370-372`) — the hole the abstractions list carried for two revisions as definitionally invisible to any state predicate | `AccessCodeRemovalNeedsTheCode` | 71 states |

`Seams.cfg` is **GREEN, exhaustive, 6 045 states generated / 410 distinct at
depth 11**, and every mutant listed above is caught by the invariant that names it.
The final reduction comes from keeping `psig`, the requirement-side one-shot
status, scoped to the OpenPGP selection just like the status it shadows.

**The shape holes are structural now.** `BugPinFreshNotSpent` ran **green** as written:
stopping `pin_fresh`
from being spent also leaves the Policy that reads `pin_fresh` satisfied, so a
second key operation on one VERIFY looked legal to the invariant that was meant
to forbid it. The repair is a ghost `pfresh` — the freshness the *requirement*
leaves behind, always spent — beside the `fresh` the Rust holds. The two are
equal in every state of the shipped tree, and they diverge under both the spend
mutant (45 states) and the selection-clamp mutant (42). OpenPGP's `psig` twin
does the same for one-shot PW1 (212). The OATH removal is the third shape: its
step recorder falls in 71 despite the resulting state already being reachable.

### The four gaps a second review found, and the two it could not close

An adversarial reviewer took both modules apart. Its two most valuable results
are **bit-identical GREENs**, which is the strongest form of "nothing could see
this": deleting the pad's retry-budget gate, and letting a host command open a
wait over a live on-panel ceremony, each left the reachable space at exactly
79 985 500 states. The mechanism for the second is that `OpenWaitFor` overwrites
`scope`, `cancelReq`, `cancelBy` and `granted`, so nothing was left to record
who owned the button first — E45's ruling with nothing to be true of, one layer
up from the cancel it had been modelled at. `ButtonFreeGuard`/`Policy` and
`LocalPinGuard`/`Policy` close both.

In the seam module it found that **`NoKeyOpOnTheAdminStatus` had no admin
surface to be about**: `pivMgm` was written by one action and read by no guard,
so the invariant's converse — a *user* status opening the *admin* surface — was
unfalsifiable. `AdminOp` costs a handful of states and `BugUserStatusOpensAdmin`
falls in 48. It also found the second `pin_fresh`-shaped hole, one applet over:
OpenPGP's `spend_one_shot_pw1` clears `has_pw1` under the one-shot PW status
(`crates/rsk-openpgp/src/keys.rs:473-488`), which `PgpKeyOp` had no term for —
`BugSigPinNotSpent`, RED in 361 once `oneShotSig`/`psig` exist. And a **refused
OATH `VALIDATE` that GRANTS the unlock was invisible**, because the `refused`
ghost provably never names that reference: exempting the action from the refusal
rule had exempted it from everything.

Two things it measured that are corrections to this page rather than defects:
`Reselect` contributes **zero** distinct states on the shipped tree, so
`ReselectPreservesAccessStatus` distinguishes exactly the two branches written
to make it distinguishable — a self-check, and it cannot see `pin_fresh` at all.
And `FactoryWipe` separated from the reboot its callers queue is **GREEN with 93
new states**: the fused step is load-bearing and had not said so.

### And a `GREEN` verdict that meant nothing

`Seams.cfg` first came back **GREEN over one distinct state at depth 1**, with
every invariant holding vacuously, because `fresh' = held'["pivPin"] /\ fresh`
is `(fresh' = held'["pivPin"]) /\ fresh` — `=` binds tighter than `/\` in
TLA+ — which turned an assignment into an extra guard and disabled both SELECT
actions. `run-tlc.sh` now reports `VACUOUS: nothing was enabled` instead of
`GREEN` when a passing run has fewer than 2 distinct states or a depth below 2.
Two is not a judgement call: below it the `Next` relation fired nothing at all.
Mutation-tested by putting the parentheses back and watching the row change.

## The third module — `RSKeyStore.tla`

The security model has a `PowerCut`, but it abstracts the store to per-record
present/absent flags and asserts its flash invariants over quiescent states.
There are two questions one layer beneath that abstraction it cannot ask: does a
torn `delete` leave metadata naming a file whose value is gone, and can the
in-RAM present-cache read a *committed* key as absent? Both are `rsk-fs`'s `Fs`
contract, not the security state machine's; both have shipped as defects; and
both are what the roadmap's refinement pilot inducts its persistent envelope
over. So the store gets its own module, for the reason the seams got theirs — a
product with the first module would multiply its state space and buy no new
interleavings, because the two share no variable.

It is a lift of the Rust abstract model that already sits beside the code:
`powercut.rs`'s four `*_landed` predicates and `powercut_model.rs`'s reboot loop,
which were reachable only by `cargo fuzz` until they became `cargo test`. The
model's variables are the committed store (`val`, `meta`), the tri-state present-
cache (`present`, `decided`) and a `dead` flag for the window a torn write leaves
the device in. `Fids` is two and `Vals` is two — the smallest sizes that
exercise every invariant: one FID to delete, one whose record a `meta_add` of the
other must not wipe, and two values so an overwrite is observable.

**The three named oracle properties, mapped onto three invariants.**
`powercut.rs` names Atomicity, Durability and Enumeration.

- **Atomicity** — a torn write lands the old value or the new one, never a third
  thing — is a property of the log-structured backend's *append*, so it is a
  **modelling assumption** here (`Put` and `MetaAdd` land atomically) rather than
  a falsifiable invariant. The Rust oracle's `Tear::Garbage` control is what
  checks it at the code level; there is no code path that produces a third value,
  so there is no mutant that can, and an invariant no mutant can break is a test
  that cannot fail. Stated, not asserted.
- **Durability** is two invariants. `NoFalseAbsent` is the reader half — the
  confirmed-absent cache bit is set only over a genuinely absent FID, because a
  false-absent *is* the "committed key lost" disaster and it opens every gate
  that reads `has_data` (audit run-36). It is **structural**: it reads straight
  out of the cache and the store, needing no cooperation from any action.
  `NoRecordLostToMetaWrite` is the writer half — a `meta_add` of one FID never
  drops another's record, the "torn `meta_add` wiped every existing record"
  crash.
- **Enumeration** is `NoOrphanedMetadata` — no `delete` leaves a metadata record
  for the file it removed. It cannot be a plain state predicate: a meta-only file
  (a `meta_add` with no `put`) legally has metadata and no value, so the
  violation is a record *outliving a delete*, which is a step. It is a `viol`
  ghost with one writer, `Delete`.
- **Enumeration over a faulted medium** is `NoSilentOrphan`. `Fs::delete` removes
  the value even when the EF_META read fails and the record cannot follow it —
  refusing there would stop every delete on the device, wipes included, for the
  lifetime of one flash fault. So an orphan IS a state the shipped tree can be
  in; what it may not do is answer `Ok` from it. Same ghost, same writer, and the
  two split the arms between them: the clause above owns every delete whose drop
  landed, this one owns the delete whose drop could not.

**Six of the seven mutation switches are tabled here** — each a shipped defect,
each RED on the invariant that names it. (`BugMetaDeleteDropsOnFault` is the
seventh, recorded with the fault-disjunct work earlier in this file.)

| Mutation switch | Rebuilds | Target invariant | Caught in |
|---|---|---|---|
| `BugDeleteValueBeforeMeta` | `fs.rs:669-671` — the two backend writes reversed, so a torn delete leaves value-gone-meta-alive (`delete_landed`) | `NoOrphanedMetadata` | 54 states |
| `BugDeleteMetaOnlyUnderPresent` | the 0x077C databug — `delete` dropping `EF_META` only under `if present_bit`, so a meta-only file keeps its record | `NoOrphanedMetadata` | 55 states |
| `BugDeleteHidesFaultedDrop` | the shipped tree before `fs.rs:676` — a faulted `meta_delete` swallowed, so the caller hears `Ok` about a record standing over a value that is gone | `NoSilentOrphan` | 61 states |
| `BugCacheFaultAsAbsent` | audit run-36 — `record` in place of `record_unless_faulted`, caching a faulted read as a decided absence | `NoFalseAbsent` | 23 states |
| `BugTruncatedScanDecidesAll` | `fs.rs:331-333` — `scan` deciding the whole FID space after a *truncated* walk, so a missed live key reads absent | `NoFalseAbsent` | 24 states |
| `BugMetaAddDropsOnFault` | the 0x077C databug's meta half — a faulted `EF_META` read rebuilt from empty, dropping every other record | `NoRecordLostToMetaWrite` | 51 states |

`Store.cfg` is **GREEN, exhaustive** over 364 distinct states at depth 6 in
about a second; every `StoreSolo_*.cfg` — the run that checks *only* the mutant's
own target — is RED, so no mutant here is caught by a sibling. The counts are an
order of magnitude, not a pin, the same as everywhere else.

**And all five are co-refuted** (`scripts/comutate.py`, whose roster now covers
`StoreMut_*`): each defect re-injected into `fs.rs` reddens `cargo test -p
rsk-fs` too. The measurement surfaced ONE gap on the way, which is the point of
running it: `meta_add_keeps_records_when_ef_meta_unknown` drives the
unknown-cache door, and nothing drove a `meta_add` over an `EF_META` read that
*faults* — the mutant that treats the fault as an empty blob stayed green.
`a_faulted_ef_meta_read_never_rebuilds_the_blob_from_empty` closes it,
re-measured killed. `SeamMut_*` joined the roster with the applet batch below;
until then it was excluded on the argument that the seam defects' fixes carry
their own YubiKey-measured regression tests — which was true of the fixes and
said nothing about the rules, three of which turned out to be asserted by the
model alone.

**What it abstracts, stated in the risk direction.** Values are two opaque
tokens: the model sees "which of two values, or absent", never a length or a
byte, so a defect that corrupts *content* while preserving presence is out of its
reach (`powercut_kani.rs` proves the byte-level `*_landed` rules Kani-side). The
`rsk-store` backend beneath `Storage` — the two-partition counter/main ring, the
`is_counter_fid` routing, wear and page reclaim, and `compact` — is a modelling
assumption: the model takes `Storage`'s contract (atomic append, a completeness
flag on enumeration) as given and does not re-derive it. `Fs::factory_wipe`'s
two-phase sweep is **not** modelled here — its ordering lives in the security
module (`SeedLeadsTheWipe`), and its own truncation guard is named as an M5/M7
gap in `crates.toml`. So `rsk-fs` and `rsk-store` are `state-partial`, not
`state-modelled`, and the ledger says exactly where the line is.

**Why it is the pilot's precondition.** The refinement pilot's persistent-
envelope obligation (R0p in the roadmap) inducts an invariant over the store's
committed state across a boot — precisely `NoFalseAbsent` restricted to a
post-`scan` state together with the durability of `val`/`meta` that `Reboot`
gives structurally. That obligation had no object while the store was unmodelled;
this module is it.

## The fourth module — `RSKeyRetryLattice.tla`

The seam module has the applets' status *lifetime* — who holds which access
status, what a SELECT or a refusal does to it. It does not have the arithmetic
*behind* establishing that status: the finite retry counter on each reference,
the maximum it is refilled to, the recovery reference that can refill it, and the
rule that a wrong attempt costs exactly one try from a budget that refuses at
zero. That is this module — PIV's PIN and PUK, OpenPGP's PW1, PW3 and RC — one
layer beneath the seam.

**It is the applet surface with no safe oracle, which is the whole reason to
model it.** The wire behaviour of these applets was attacked with a real YubiKey
(the ~47 group-E findings). The retry ladder cannot be: measuring a real PUK
ladder to exhaustion *blocks the card*, and once blocked the only way back takes
the keys. So the one place an exhaustive check of every verify/block/recover
interleaving runs at all is here. A fourth module and not more of the seam one
for the measured reason the seam gave for being a second: the two share no
variable — the seam has statuses and selections, this has counters — so a
product multiplies state and buys no new interleaving.

**Administrative recovery is part of the lattice.** Each reference has a stored
maximum (`maxima`), and a successful comparison restores that reference's count.
A presented PUK also restores the PIN; a presented resetting code restores PW1.
The remaining doors use standing statuses:

| Door | Authority | Counter effect |
|---|---|---|
| OpenPGP SET PIN RETRIES (`F2`) | PW3 | Each nonzero byte sets that reference's maximum and count; an unset RC keeps zero tries |
| PIV SET RETRIES (`FA`) | PIN **and** management key | New PIN/PUK maxima and counts, then default verifiers; PIN status cleared on success |
| OpenPGP RESET RETRY (`P1=02`) | PW3 | Replace PW1 and restore its stored maximum |
| OpenPGP PUT DATA `D3` | PW3 | Set RC and restore its maximum, or clear RC and set its count to zero |
| OpenPGP PUT DATA `F9` (KDF) | PW3 **and** no private keys | Reseed PW1/PW3, restore their maxima and deactivate RC |

`held` represents statuses coarsely. PW1's modes share a counter but a wrong
attempt clears only the status for its own P2; the other mode may stay held.
The model therefore permits a wrong PW1 attempt to preserve `held`. Ignoring
that behaviour made the RESET RETRY guard mutant survive: the model could not
reach a reduced PW1 budget beside the other mode's standing session. Management
authentication has no counter. Key presence is a nondeterministic input to KDF,
as the comparison result is to VERIFY; key lifetime is outside this module.
An RC verifier's presence is separate from its count, so a blocked code can be
refilled by F2, while an unset one cannot.

**Three step invariants and one state invariant:**

- `NoAuthWhenBlocked`: no authentication on an exhausted direct or recovery
  reference.
- `WrongAttemptIsCharged`: a wrong attempt against an unblocked reference
  spends exactly one; recovery spends the recovery reference's budget.
- `BudgetRisesOnlyWithItsSecret`: a rise requires the presented secret or the
  administrative authority in the table, and uses the existing or newly set
  maximum.
- `CountWithinMaximum`: each count is at most its stored maximum in histories from
  `Init` with only completed, fault-free commands.

**The last property is not a crash invariant of the firmware.** F2 persists
`EF_PW_PRIV` before `EF_PW_RETRIES`. A cut during an increase can leave count 10
under maximum 3; the host test
`a_cut_during_an_increase_can_leave_the_count_above_its_maximum` witnesses this
across every storage-operation cut. Wrong guesses then consume the persisted
count one at a time; a correct VERIFY restores the still-stored maximum. The
new count was authorised by PW3, so this is not an unauthorised refill, but the
persisted records disagree. The opposite ordering protects a *lowered* maximum
from retaining its old, larger count. A later completed wrong VERIFY
does not repair that mismatch; the fault-free history assumption excludes it.
Atomicity across both records, older records, arbitrary read/write failures and
interrupted commands are outside
this model; `SEC-LAT-004` must not be read as a production all-path proof.
PIV FA likewise writes the counters before replacing the verifiers: its two
statuses authorise a rise even if a later replacement fails.

Each mutation has a full-invariant and a solo configuration, and a Rust twin
in `formal/comutants.toml`:

| Mutation switch | Defect | Target invariant |
|---|---|---|
| `BugUseWhenBlocked` | Authenticate with an exhausted direct or recovery reference | `NoAuthWhenBlocked` |
| `BugWrongDoesNotSpend` | A wrong guess costs nothing | `WrongAttemptIsCharged` |
| `BugRecoveryWithoutSecret` | Recover with a wrong PUK or resetting code | `BudgetRisesOnlyWithItsSecret` |
| `BugSetRetriesWithoutAdmin` | F2 accepts no PW3 | `BudgetRisesOnlyWithItsSecret` |
| `BugSetRetriesOnUserStatus` | F2 accepts PW1 as PW3 | `BudgetRisesOnlyWithItsSecret` |
| `BugSetRetriesRefillsOldMaximum` | F2 refills to the replaced maximum | `CountWithinMaximum` |
| `BugSetRetriesKeepsCount` | F2 lowers a maximum and leaves the count above it | `CountWithinMaximum` |
| `BugPivSetRetriesWithoutMgm` | FA accepts PIN alone | `BudgetRisesOnlyWithItsSecret` |
| `BugPivSetRetriesWithoutPin` | FA accepts management authentication alone | `BudgetRisesOnlyWithItsSecret` |
| `BugResetRetryWithoutAdmin` | RESET RETRY P1=02 uses PW1's session as authority | `BudgetRisesOnlyWithItsSecret` |
| `BugResetCodeWithoutAdmin` | D3 uses PW1's session as authority | `BudgetRisesOnlyWithItsSecret` |
| `BugKdfWithoutAdmin` | F9 uses PW1's session as authority | `BudgetRisesOnlyWithItsSecret` |
| `BugKdfWithKeys` | F9 reseeds beside an existing private key | `BudgetRisesOnlyWithItsSecret` |

The three OpenPGP replacement mutants still need a PW1 session to open the
DEK after removing the PW3 guard. A model that let them refill with no session
would miss that second gate. D3 and F9 also have a PW3 check in the APDU
dispatch; their Rust twins remove the helper check only. Direct helper tests
prove its own contract, while the dispatch continues to refuse the wire call.
The KDF key-presence mutant uses a spent PW1 count,
so its counterexample is a forbidden rise beside a key, not merely an unchanged
budget on a command the policy refuses.

The induction probe admits arbitrary counts **within** their maxima, arbitrary
statuses, and an inactive RC only with zero tries; every successor must preserve
those facts. This is stronger than checking reachability from `Init`, but still
bounded by `Max`. The all-blocked state answers VERIFY with a refusal and is not
a deadlock. OATH's MAC code and the OTP slot code have no retry counters and
stay outside this lattice, as do verifier cryptography and wire framing.

## The fifth module — `RSKeyAppletPolicies.tla`

The lattice above contains every applet reference that actually has a retry
counter. OATH's YKOATH MAC access code and Yubico OTP's six-byte slot code do
not; assigning them invented counters would prove a different protocol. The
remaining M4 work therefore lives in a separate stateful-policy module:

- PIV `NEVER` / `ONCE` / `ALWAYS` slot policy and the freshness an `ALWAYS`
  operation spends;
- OpenPGP algorithm-attribute changes invalidating the old private/public key
  pair before the new attribute is visible;
- OATH access-code and per-credential touch gates;
- Yubico OTP configure/update/delete/swap under the stored slot code, plus the
  combined persisted-use/RAM-session replay position.

The four applets **fit in one module**: `Policies.cfg` is GREEN and exhaustive at
the size, depth and wall the Results table above records for it, against the
floor `formal/floors.txt` holds it to. Ten solo mutants each break their own
target — the distinct count each stops at is the same table's `PolicySolo_*`
row, and it is worker-scheduling dependent the way every RED row's is, so it is
not retyped here:

| Mutation switch | Target invariant |
|---|---|
| `BugPivPolicyIgnored` | `PivOperationNeedsSlotPolicy` |
| `BugPivAlwaysDoesNotSpend` | `PivAlwaysSpendsFreshness` |
| `BugPgpAttributeKeepsKey` | `AttributeChangeInvalidatesTheKey` |
| `BugOathCodeIgnored` | `OathCredentialNeedsItsGates` |
| `BugOathTouchIgnored` | `OathCredentialNeedsItsGates` |
| `BugOtpCodeIgnored` | `OtpSlotMutationNeedsItsCode` |
| `BugOtpCounterRepeats` | `OtpCounterNeverRepeats` |
| `BugOtpPressTypesUnpersisted` | `OtpCounterNeverRepeats` |
| `BugOtpBootKeepsPosition` | `OtpCounterNeverRepeats` |
| `BugOtpSwapKeepsSession` | `OtpCounterNeverRepeats` |

The OpenPGP mutant exposed a real implementation gap: PUT DATA C1/C2/C3 could
change an attribute while the old key pair remained. The tree now deletes the
private and public slot records before publishing a changed attribute; the
host regression `changing_algo_attr_invalidates_the_key_pair` fails on the old
ordering. This is a firmware behaviour change, hence `bcdDevice` 0x095B.

All ten `PolicyMut_*` are co-refuted, the first seven since the applet batch
below — the "later batch" this paragraph used to promise. Each of the other nine
reddens its own crate's slice: PIV's two at `auth.rs`, OATH's two at
`cmd_calculate`, and OTP's five at the configure/update gate, at
`next_use_counter`, and at the press, boot and swap halves of the replay
position.

### The applet batch — 24 mutants, and the five rules nothing held

The first 43 co-refutation patches put 31 of themselves in `rsk-fido`,
`rsk-device` and `rsk-fs`. `rsk-piv`, `rsk-openpgp`, `rsk-oath` and `rsk-otp` —
33 773 lines, and the subject of four of the nine modules — held **none**. So
"the applet models are green" was fidelity nobody had measured, and each of the
three exclusions above was an argument rather than a measurement. Extending the
roster over `SeamMut_*`, `LatMut_*` and `PolicyMut_*` measured them.

**Nineteen of the 24 were co-refuted on the first run. Five came back `gap` —
and an adversarial review of the batch then found that two of those five were
not the tree's fault but the batch's:** the patch modelled a different defect
from the switch it was named after. Both halves are worth recording, because the
first is what co-refutation is for and the second is what it costs.

**Three real gaps, each closed by a regression:**

| Gap | What the code level could not see |
|---|---|
| `BugSigPinNotSpent` | `spend_one_shot_pw1` clearing PW1 under the one-shot PW status — the §7.2.10 rule that one VERIFY signs once. No host test wrote C4 = `00` at all. |
| `BugRemoveCodeUnvalidated` | SEC-SEAM-006's own defect. The model's blindness here was closed two revisions ago; the Rust half was asserted by nobody, so `73 00` past the gate was a green run. |
| `BugRefusedValidateGrants` / `BugRefusedValidateDropsUnlock` | Both directions of a refused OATH VALIDATE — one that *unlocks* while answering `6A80`, and one that drops a standing unlock a MAC challenge-response has no counter to protect. |

`the_one_shot_pw_status_spends_pw1_at_the_signature`,
`the_removal_is_behind_the_same_gate_as_the_install` and
`a_refused_validate_neither_grants_nor_drops_the_unlock` close them, each
re-measured killed with its mutant applied and each failing on exactly one
assertion rather than taking a suite down with it.

**Two were the batch's own defects, and both resolve to `unreachable`:**

- `BugPinFreshOutlivesPin` was patched by deleting `self.pin_fresh = verified`
  from `Session::set_pin` — which is the **inverse** defect. That writer is the
  only one that ever sets freshness true, so the patch makes an ALWAYS slot
  permanently unusable: fail-closed, where the switch is fail-open. All eleven
  failures read "expected 9000, got 6982" — not one was an operation that should
  have been refused succeeding. The faithful mutant is green, and the reason is
  the finding: `pin_fresh` has exactly one reader,
  `crates/rsk-piv/src/auth.rs:63`, **conjoined** with the status it refines, so a freshness that outlives `has_pin` authorises
  nothing.
- `BugCardResetKeepsStatus` was patched by neutering the whole `reset_card`
  call, which also stops the SELECTION being dropped — and the only test that
  fell asserts the selection and never verifies a PIN. With the faithful mutant
  (an empty applet slice; the selection still goes) the slice is green, because
  every route back to an applet after a card reset is a fresh
  `select(reselect = false)` and all three status-carrying applets re-lock there.

Neither is a hole in the tests: both are defence in depth whose removal changes
no observable behaviour, which is a stronger answer than a gap and a weaker one
than a kill. The lesson is the one this file keeps relearning one layer at a
time — **a red run is not evidence until you read WHY it went red.** A kill for
the wrong reason is the same failure as a green that proves nothing, wearing
the opposite colour. Two of 24 patches had it, and no amount of staring at
verdict columns would have shown it; reading the panic messages did.

A third entry needed re-deriving without changing its verdict:
`BugPwStatusIgnoresAdmin` widened `put_pw_status`'s inner PW3 gate, which the
dispatch's `write_authorized` shadows — the wire command still answered `6982`,
so the kill measured a defence in depth rather than the modelled defect. It now
widens both layers, and `put_data_c4_refuses_a_user_status` drives the command
so the outer gate is asserted too.

The live roster is **103 entries: all 97 executable patches killed, six
unreachable with recorded evidence.**

## The sixth module — `RSKeyAdminSurface.tla`

The surface that decides which applets EXIST and who may touch device identity:
the enabled-applications mask (`rsk-devconf`, ykman's `config usb` set), the
always-on carve-out that keeps a disable reversible, and the operator-presence
gate on the privileged `rsk-rescue` commands. A separate module because it shares
no variable with the others, and because its central claim is a *sequence*
property — "no series of config writes can strand the device unable to
re-enable an applet" is about the reachable space of the mask, not about one
write.

Four invariants, three of them ghosts and one structural, each with a mutant on
a real defended site — and two of the four mutants are **shipped defects**, not
removed defences:

| Mutation switch | Rebuilds | Target invariant | Caught in |
|---|---|---|---|
| `BugMaskIsCosmetic` | **the pre-`0x084A` tree, shipped**: `USB_ENABLED` echoed in DeviceInfo while SELECT and dispatch never consulted it — `ykman config usb --disable` disabled nothing (`crates/rsk-sdk/src/applet.rs:259-261`, fed at `crates/rsk-device/src/ccid.rs:255-266`, consulted at `:389`) | `DisabledAppletNeverDispatches` | 10 states |
| `BugLockWriteResetsCaps` | **audit run-35, shipped**: a lock-code-only write strips to zero bytes, stored verbatim as an EMPTY record that `read_enabled_caps` reads as `SUPPORTED_CAPS` — every disabled application silently re-enabled (`crates/rsk-devconf/src/lib.rs:310-317`, the merge) | `DisableSetSurvivesLockWrite` | 9 states |
| `BugAdminGateable` | the `APPLET_CAPS` cap-`0` carve-out removed (`crates/rsk-device/src/ccid.rs:80-87`): management/vendor/rescue gated by the mask, so one disable-everything write is irreversible | `AdminSurfaceAlwaysReachable` | 2 states |
| `BugPrivilegedOpUngated` | `require_presence` removed (`crates/rsk-rescue/src/lib.rs:149-151`): keydev signing, cert/config writes, BOOTSEL reboot and fuse burns driven by the USB host alone | `PrivilegedOpNeedsPresence` | 10 states |

`Admin.cfg` is **GREEN, exhaustive over 8 distinct states** — honestly tiny,
because the state *is* the 3-capability mask's power set and every property
beyond reachability is a step ghost. The structural one is the interesting
shape: `AdminSurfaceAlwaysReachable` is `TRUE` in every state on the shipped
tree precisely because the admin channel is *not* a function of the mask; the
mutant ties it to the mask and the empty set falls out immediately.

**All four are co-refuted** — the first batch to measure **4/4 killed with no
gap**: the enforcement pair falls to
`a_disabled_application_is_invisible_not_just_unreported` and
`set_enabled_hides_a_disabled_applet`, the carve-out to
`the_recovery_applets_can_never_be_disabled`, the presence gate to the rescue
suite's denied-presence cases, and the run-35 merge to its own regression pair
(`a_partial_write_config_keeps_the_fields_it_does_not_mention`,
`trimming_an_over_cap_record_never_evicts_the_enabled_applications_policy`).

**What it does NOT cover, stated.** The config write is modelled ungated
because the default build ships it ungated — ykman parity, a maintainer ruling,
and a documented *reversible* DoS in the threat model; the `strict-config`
presence gate is a build flag orthogonal to every invariant here. The
config-lock code's unsealed-disclosure hole (audit run-30: never persist, never
echo) is data handling inside one write, carried by
`config_lock_code_is_stripped_and_not_echoed` rather than by a state machine. The
lock's enforcement is not modelled either. It only removes `WriteConfig`
transitions, which leaves every invariant here standing, but it narrows what
`AdminSurfaceAlwaysReachable` promises: the channel stays open, and a device locked
with a code its owner does not hold — any host can set one on a device that has
none — is re-enabled only through a factory wipe. It is held by `rsk-devconf`'s
`lock_tests.rs` and ykman's own `test_set_lock_code`.
The rescue commands' payloads — phy records, KEYDEV signing, the fuse and
rollback machinery — are single-step and live in that crate's five test files.

## The seventh module — `RSKeyTrustedDisplay.tla`

The display build's whole reason to exist is one promise —
**WhatIsConfirmedIsWhatIsShown** — and until now it had no model. The ledger
carried it as `rsk-display`'s named gap; this module is the discharge,
decomposed into the three rules a model checker can actually hold, because the
umbrella sentence is a conjunction and a registered property nothing checks is
what the registry refuses:

- `ConfirmNamesTheOperation` — an operation that names a relying party
  completes only through the card that names it. The PIN pad cannot substitute:
  its title is `'static`, *never* RP data
  (`crates/rsk-fido/src/clientpin.rs:604-605`, consumed at
  `getassertion.rs:694-695`, `makecredential.rs:767-768`, `u2f.rs:107`);
- `StaleTouchApprovesNothing` — the touch controller reports *level, not
  edges*, so a finger already down when the card paints would read as a tap on
  it; the release edge is the whole defence, and it is two layers — the ambient
  chokepoint (`crates/rsk-display/src/power.rs:53-63`) and the ceremony's own
  release wait (`crates/rsk-display/src/presence.rs:192`);
- `OnlyAllowConfirms` — Deny, the power button, timeout and CTAPHID cancel all
  end as Cancelled (`crates/rsk-display/src/presence.rs:111-118`); the
  Allow/Deny rectangles are disjoint and a stray touch above the band is no
  button at all (`crates/rsk-ui/src/lib.rs:252-260`).

All three are ghosts, and the module says why plainly: a completed ceremony
leaves nothing on the glass, so no reachable *state* distinguishes a phished
Confirmed from an honest one — the property lives entirely at the step that
produced the outcome.

**Two of the three mutants are shipped display-build defects.**

| Mutation switch | Rebuilds | Target invariant | Caught in |
|---|---|---|---|
| `BugPadSubstitutesForCard` | **audit run-28 F1, shipped**: built-in UV deleted the RP card — `up_collected` from the pad skipped the confirm on the very build whose point is showing WHO you authenticate to | `ConfirmNamesTheOperation` | 6 states |
| `BugPreScreenTouchApproves` | **audit run-33's class, shipped**: the onboarding choice committed by a pre-screen touch; the level-not-edges hazard, ambient chokepoint removed | `StaleTouchApprovesNothing` | 6 states |
| `BugAnyTapApproves` | the `hit_confirm` separation collapsed — a deny is an approve, a stray brush signs | `OnlyAllowConfirms` | 6 states |

`Display.cfg` is **GREEN, exhaustive over 5 distinct states** — the ceremony is
modal (the worker blocks in `confirm_wait`), so the space is genuinely this
small and the floor sits one under it rather than at a third: at this size
losing even one state means an action died.

**All three are co-refuted, the second consecutive zero-gap batch**: run-28
F1's own regressions kill the `needs_confirm` collapse (3 tests), the ambient
chokepoint falls to `a_finger_already_down_is_not_a_tap_on_what_just_appeared`
(with the ceremony layer's own kill,
`a_finger_still_down_when_the_prompt_appears_cannot_approve_it`, recorded as
the second edge), and the zone collapse to `a_deny_tap_is_a_real_decline` and
its siblings.

**What it does NOT cover, stated.** Card-swap mid-wait is structurally absent —
the ceremony is modal and single-threaded, so "the card's content" is honestly
one bit here; the day a second painter can reach the glass mid-ceremony, that
abstraction is the first thing to attack. The PIN pad's own arithmetic is the
security module's fourth door; the menus and settings flows are navigation over
the same armed-touch chokepoint — the device PIN itself is not, since it carries
its own persistent ladder and gates a host surface too (PLAT-MODEL-011); and the screens'
rendering geometry (paint == hit-test) is `rsk-ui`'s reviewed, tested territory.

## The eighth module — `RSKeyBootHardening.tla`

`firmware/` is the one workspace member with **no host tests by construction**:
its checks run at build time and on hardware, nowhere in between. "Model where
you cannot measure" is this tree's stated rule, and the two machines living at
the reset line are its purest case — the model is the only instrument that can
exercise their interleavings at all.

**The one-shot at-rest lap.** Seal migrations re-key secrets from the pre-OTP
(chip-serial) root to the OTP root, and the log-structured store keeps the
superseded weak copy readable in a raw flash dump until a compaction lap pushes
it off the medium. `EF_HARDENED` says the lap has run
(`crates/rsk-fs/src/lib.rs:29-126`); the boot runs it iff the marker is absent
and writes the marker only after `compact()` returns Ok
(`crates/rsk-fs/src/lib.rs:128-146`) — marker AFTER scrub, the same write-order
family as the store's delete and the PIN flows' revoke. The boot glue keeps only
the OTP gate and the placement of the stall (`firmware/src/main.rs:813-829`).
Every *lazy* re-key **or delete** after the lap must re-arm it — a tombstone
appends too: **run-35 found four of five re-key sites skipping exactly that**,
and the swept sites are the module's citations. *After the lap* means after any
lap this device ever ran, the boot pass at `firmware/src/main.rs:772-809`
included: the marker latches once, so a boot that skipped a record — a faulted
`read_key`, a refused `put` — leaves it standing over the boot that finally
migrates that record. Those six arms re-arm for that reason, not because they
run late.

**The scratch-word lock carry.** The clientPIN soft lock rides a warm reset in
`WATCHDOG.scratch2` so a host-requestable reboot cannot launder the
three-strikes batch, and the rule the file itself states is THE WHOLE LOCK
MOVES (`firmware/src/pin_lock.rs:18-21`): carrying the engaged flag without the
mismatch batch lets a host stop at two wrong PINs and reboot — the budget
laundered two attempts at a time. The security module owns the *total* drop
(`BugSoftLockLostOnWarmReset`); this module owns the *partial* one, which that
mutant cannot express.

**Two invariants, both structural — deliberately no `viol` ghost**: a liar
marker and a half-carried lock are *states* the machine sits in, not steps it
erases, so the strong form is available.

| Mutation switch | Rebuilds | Target invariant | Caught in |
|---|---|---|---|
| `BugRekeyKeepsTheMarker` | **audit run-35, shipped at 4 of 5 sites**: the lazy re-key leaves the marker standing over its new weak leftover — no future boot ever scrubs it | `MarkerNeverLies` | 2 states |
| `BugMarkerBeforeScrub` | the `compact().is_ok()` short-circuit dropped: a torn lap claims completion, and the weak copies it left ride under a set marker forever | `MarkerNeverLies` | 26 states |
| `BugPartialLockCarry` | the half carry `pin_lock.rs` names as the laundering: engaged rides, the batch is dropped | `TheWholeLockRides` | 26 states |

`Boot.cfg` is **GREEN, exhaustive over 24 distinct states at depth 5**, no dead
action.

**Co-refutation was deliberately out for this module, and the exclusion turned
out to be covering two sites nobody had opened.** The stated ground was that two
of the three defended sites live in `firmware/`, which `cargo test` cannot
reach. One did. The scratch-word carry's model conjunct is `Boot`'s
`lock' = recorded`, and that assignment is `restore_pin_lock` in
`crates/rsk-fido/src/state.rs:565-568` — `firmware/src/pin_lock.rs` holds the
register encode, not the restore. The marker-after-lap order really was in
`firmware/`, where a patch could never have scored a kill anyway (a build
failure is `build-broke`, not a kill), so it was lifted into
`rsk_fs::run_at_rest_lap` with the host test the patch must break, and the
firmware keeps only the OTP gate and the placement of the stall.

All three switches are registered co-mutants now, each measured `killed` and
each failure read for its direction rather than its colour:
`BugRekeyKeepsTheMarker` (`requesting_a_rescrub_clears_the_hardened_marker`,
`crates/rsk-fs/src/fs_tests.rs:423` — the marker SURVIVED),
`BugMarkerBeforeScrub`
(`the_at_rest_lap_writes_its_marker_only_after_a_completed_scrub`,
`crates/rsk-fs/src/fs_tests.rs:543` — the marker is PRESENT over a torn lap,
read off the medium past `Fs`'s cache), `BugPartialLockCarry`
(`pin_lock_round_trips_and_boot_leaves_it_alone` at
`crates/rsk-fido/src/state_tests.rs:189`, `left: 0 right: 2` — a live batch
ERASED by the restore). The last is patched CONDITIONALLY on `engaged`, because
the model's switch diverges only at `recorded = "batch"`: an unconditional drop
also fires where the model says the restore is correct, and killed on
`crates/rsk-fido/src/state_tests.rs:174`, an assertion whose model image is
unchanged behaviour. Its slice is `-p rsk-fido` and stays there. Widening it to
`-p rsk-fido -p rsk-device` was driven as a 2x2 against the rsk-device case
present and absent, and every arm read `killed`, because `run_one` keys on ONE
command's exit code and the fido half already fails. What widening costs is the
recorded evidence: no slice carries `--no-fail-fast`, cargo schedules
`rsk_device` first, and the wide row then records that binary's failure in place
of the kill above.

The lazy re-keys also carry their earlier direct closure:
`pin_verifier_and_pinwrapped_seed_migrate_at_verify` (rsk-fido) and
`kbase_migration_reseals_slots_and_pin_falls_back` (rsk-piv) pin
`EF_HARDENED` cleared after the migration, and each was proved able to fail by
removing its own site's re-arm in a worktree — the first probe removed the
*panel* site by mistake and the fido test rightly stayed green, which doubles
as the asserts' specificity check. The panel path's own twin
(`spend_and_verify_pin_at`, the fourth PIN door) and the OATH/OpenPGP site
asserts remain open, recorded here rather than implied. The boot-wiring gap that
stood here is CLOSED. `crates/rsk-device/src/ctap_tests.rs:126-148` drives only
`engaged: true, mismatches: 3`, so `a_warm_boot_carries_a_sub_limit_batch_in`
was added beside it for the other arm — and what that case alone catches is not
`BugPartialLockCarry`, which the ordinary rsk-device host row catches too, but a
CONDITIONAL wiring: guard `restore_pin_lock` with `if boot.lock.engaged` and the
sub-limit case falls `left: 0 right: 2` while the twin above stays green;
delete the case and that same defect leaves the row at rc 0.

**The open hardware assumption, and what running it the other way cost.**
`PowerOnClearsScratch2` was a named Boolean `ASSUME` that every generated Boot
configuration assigned `TRUE` — and that no action read. Deleting the `ASSUME`
line left `Boot.cfg` bit-identical: 77 states, 24 distinct, depth 5, before and
after. It named the open question in a way that made it impossible to ask.

`ColdReset` reads the constant now, and `BootCarry.cfg` runs the `FALSE` arm — a
chip whose power-on leaves the word standing, which makes a cold reset
indistinguishable from a warm one. (The tag cannot separate them either: a
carried word carries a valid tag. The tag defends against an *undefined*
register, which is a third case and reads as clear.) Both arms are in the safety
tier, and the measurement is this:

| | states | distinct | `MarkerNeverLies` | `TheWholeLockRides` |
|---|---:|---:|---|---|
| `Boot.cfg` — clears | 77 | 24 | GREEN | GREEN |
| `BootCarry.cfg` — carries | 67 | 18 | GREEN | GREEN |

All three boot mutants redden on **both** arms, and on the same invariant each
time — and that is a row now rather than a sentence. `BootCarryMut_*.cfg` runs
each of the three on the `FALSE` arm, one invariant apiece, so a RED there names
the same defect its `BootSolo_*` twin names and cannot be a sibling invariant
reporting a mutant gone unreachable. Measured: `MarkerNeverLies` in 2 and 20
distinct, `TheWholeLockRides` in 20, against 2 and 26 and 26 on the arm that
clears (at the runner's default two workers — a RED row's distinct count belongs
to the search rather than to the model, and one worker gives 2/21/21 and
2/17/17). It was measured once when the arm landed and then thrown away, which is
how "both arms behave" becomes something nobody can re-check. What no ROW holds
is that these three files exist at all, because `run-tlc.sh` lists the family
with `ls`; `test_every_boot_mutant_runs_on_the_arm_that_carries_too` pins their
count and their arm instead.

So the assumption buys **reachability, not safety**: six distinct states go
unreachable without it, and no invariant this module checks — nor the detection
of any defect it models — rests on the silicon fact. The board measurement is
still worth taking, and `assurance/assumptions.toml` says what would settle it;
but its risk direction is *usability*, not security, because a word that rides a
power cycle carries the mismatch batch with it, which locks harder rather than
softer.

**And the rule that came out of it.** `scripts/assumption_gate.py` refuses an
assumption that every configuration pins the same way, and one no *reachable*
definition reads — the two halves of the shape above, each checked directly
rather than inferred from a state count nobody would think to compare. Driven
against the pre-change model it reports both. A defect switch (`Bug*`, `Fix*`,
`Mutate*`, `Check*`) is *meant* to be pinned per configuration and is excluded by
name.

The second half started out weaker than its own message. It asked whether the
module mentions the name **anywhere** outside its declaration and its `ASSUME`,
and `Orphan == PowerOnClearsScratch2` with nothing mentioning `Orphan` passes
that while being exactly as inert as the `ASSUME` the rule was written for —
measured on a toy module, `NO PROBLEMS`. It walks the definition graph from the
names the configurations actually run or check now, and both directions are in
its table: an orphan definition is refused, a constant two hops from a checked
name is clean.

**What it does NOT cover, stated.** The device is OTP-provisioned (`mkek`
present — a pre-OTP board never laps and has nothing to scrub); the 0x0854
legacy-canary aliasing that motivated the derived-engaged decode is below this
floor; `ensure_seed`, the reset window's warm keying and the full BootState
carry are the security module's; the seal migrations' own torn-write safety is
the store module's and the power-cut oracle's; TRNG health gating and USB
bring-up order are M8's transport territory.

## The ninth module — `RSKeyTransport.tla`

`rsk-usb` was the last workspace member no module covered, and the CTAPHID
frame reassembler (`crates/rsk-usb/src/ctaphid.rs:453-531`) is a genuine
sequence machine — `in_tx` carries across the frames of a multi-frame message.
It is already unit-tested and fuzzed, and that is exactly the point of also
modelling it: every one of those exercises a *single* `feed`, or a fuzzer's
random stream checked for "no panic". The security properties are not about one
frame — they are about what an interleaving of channels can *assemble*, which is
an invariant over a transaction's reachable space that a per-frame test does not
assert and a sampling fuzzer does not prove.

- `NoCrossChannelSplice` — a continuation on a channel other than the
  in-progress transaction's is `CHANNEL_BUSY`, the owner's transaction left
  intact (`crates/rsk-usb/src/ctaphid.rs:503-505`); one host application's bytes
  must never assemble into another's message;
- `NoSequenceGap` — an out-of-order continuation aborts rather than filling the
  gap (`:507-510`); the reassembler never completes a message the host did not
  send in that order;
- `NoBufferOverrun` — an INIT declaring more than `CTAP_MAX_MESSAGE` is refused
  (`:484-486`), and the chunk count never passes the ceiling; in a `no_std`
  image passing it is an out-of-bounds write, so this one is **structural** (the
  other two are ghosts — a splice and a desync leave no trace in the completed
  message, they are steps).

| Mutation switch | Removes | Target invariant | Caught in |
|---|---|---|---|
| `BugContIgnoresChannel` | the `cid != self.cid` busy check on a continuation | `NoCrossChannelSplice` | 11 states |
| `BugContIgnoresSeq` | the `seq != self.seq` abort | `NoSequenceGap` | 10 states |
| `BugInitLenUnchecked` | the `bcnt > CTAP_MAX_MESSAGE` refusal | `NoBufferOverrun` | 8 states |

`Transport.cfg` is **GREEN, exhaustive over 13 distinct states at depth 4**, no
dead action — `CTAPHID_INIT` always resyncs, so `Init` is enabled in every state
and the graph never dead-ends. **All three are co-refuted, the third
consecutive zero-gap batch**: `cont_wrong_cid_busy`, `wrong_seq_aborts` and
`bcnt_too_large` each catch their mutant in `cargo test -p rsk-usb`.

**What it does NOT cover, stated.** A chunk is one bit of provenance, not 57/59
payload bytes — the three properties never look at contents; a `CTAPHID_INIT`
mid-transaction is a legal resync (a takeover, not a splice: B's fresh buffer
holds B's chunks). IN backpressure recovery is a liveness property, and **no
liveness proof is claimed from CTAPHID evidence**. Keepalive writes remain
bounded in `write_frames` (`crates/rsk-usb/src/ctaphid.rs:1037-1049`), with host
tests for abandonment and draining (`crates/rsk-usb/src/ctaphid_tests.rs:479,501`).
Terminal responses instead retain the blocked write; after the grace period,
a replacement request, CBOR cancellation or a new USB epoch can release it.
`crates/rsk-usb/src/ctaphid_tx_tests.rs` exercises this through the async `run`
loop. No formal mutation record stands behind these timing checks:
`write_frames`, `FrameSink` and `TX_TIMEOUT` appear
in none of `formal/comutants.toml`, `formal/floors.txt` or `formal/runs.toml`,
and `scripts/comutate.py` excludes liveness switches from the roster by design.
CCID framing and the `secure_pin` codec are single-step, Kani-proved and
unit-tested; keyboard framing is unit-tested only —
`crates/rsk-usb/src/kbd.rs` has no Kani harness.

## Phase 4 — trace validation: recorded sessions replayed against the model

Everything above keeps model↔code fidelity by hand — citations name the code
each action claims to abstract, mutants prove the model *can* catch defects,
co-refutation proves the code level catches the same defects. What none of it
measures is whether the code **as it runs** stays inside the model's behaviors.
Phase 4 adds that empirical half, MongoDB-style: record a real session, force
the model through it step by step, and let TLC judge.

The pipeline, each stage falsifiable:

1. **Record** — `formal/record-seam-trace.py` drives a scripted CCID session
   against a live `tools/emu` (SELECTs across all three applets, a failed and a
   successful PIV VERIFY, PW1/PW3, a card reset, a power cycle) and writes
   `formal/traces/seams-session.jsonl`: wire-level events with the *observed*
   status words. The committed trace really was recorded — the `6982` in it is
   the emulator's own answer to a wrong PW3, a YubiKey's; PIV's is `63Cx`.
2. **Map** — `scripts/trace_map.py` turns wire events into model actions, and
   is deliberately STRICT: an unknown event, an unmappable status word, a
   verify against an unselected applet are hard errors, never silent stutters —
   a mapper that skips what it does not understand is a checker that stopped
   checking. The one state it keeps is the current selection, which decides
   `Reselect` vs `SelectOther` exactly as the Dispatcher's `reselect` flag
   does. A `check-assurance.sh` row holds the committed `TraceSeamsData.tla`
   against the committed trace (neither can drift alone), and the mapper
   carries its own 12-case mutation table.
3. **Replay** — `TraceSeams.tla` extends the seam model with a position index:
   `TraceNext` at step `i` takes *exactly* the recorded action, so the whole
   behavior space is the one linear run and a step the model refuses leaves no
   successor — **a divergence is a TLC deadlock at the exact step**. The
   model's own invariants are checked along the way. The committed session
   replays GREEN: 13 actions, distinct = 14 = length + 1.
4. **Refuse** — `TraceSeamsBad.tla` replays a hand-written session the model
   must reject (a PIV key operation with no VERIFY behind it) and `floors.txt`
   requires that row **RED**: it deadlocks at step 2, which is the harness
   demonstrating it can reject a session at all. Both rows are in the weekly
   `safety` tier.

**What a GREEN row claims, precisely.** "These recorded sessions are behaviors
of the model" — evidence about the sessions, not a proof about all runs.
Coverage grows by recording richer sessions (the OATH doors, the refused
CHANGE flows, longer interleavings); regenerating is three commands, documented
at the top of the recorder. The two harness modules duplicate ~15 lines because
`EXTENDS` cannot be parameterized by a configuration — kept in lockstep, said
in both.

That seam replay is supplemental evidence. The roadmap's R4a/R4b target is the
full `RSKeySecurityState`, and that pipeline is separate:

1. `tools/emu --security-trace` emits only raw, non-secret C-state fields around
   each CBOR boundary: record sizes/presence, retry and permission bytes, token
   flags, slot counts, cursor counters, lock and boot flags. It never exports a
   PIN verifier, token, seed, credential, or rpId hash. `action_hint` and the
   implementation's `abstract_token()` result travel beside the raw fields but
   are explicitly untrusted.
2. `scripts/security_trace.py` independently infers B micro-actions from raw
   before/after differences. Unknown state changes are fatal. Each instrumentation
   point declares `coarse, k=8`; a no-change command maps to an explicit B
   stutter, while setPIN, token issuance, makeCredential and getAssertion expand
   to their real `RSKeySecurityState` action paths.
3. `TraceSecurity.tla` computes β from the raw record and compares it with B at
   every boundary (R4a). It also compares the untrusted Rust α with
   `RSKeyTokenView!TokenGamma(B)` (R4b). `RSKeyTokenView.tla` is the one γ
   definition the phase-5 INSTANCE will consume too.
4. The committed trace is five suites through one emulator lifetime —
   `09_tokenless_gate_no_pin`, `21_pin_webauthn`, `16_always_uv_gate`,
   `20_clientpin`, `27_reset_window` — and has 40 CBOR boundaries, 74 B steps,
   22 distinct model actions and 7 gate boundaries. Those
   are ratchets in `floors.txt` beside every other one, not literals in the
   script, and every run prints both the reached set and the model actions no real
   traffic reached. The same validation runs inside the socket emulator-suites CI
   row.
5. A **power cycle is a recorded boundary** (`command_raw` `0xFF`, schema 6).
   Without it the replug between suites moved security state outside every
   boundary and the replay saw a discontinuity it could not explain — which is
   why the trace used to be one suite. It is also the only way `PowerCut` is
   reached.
6. The reset sweeps run once per live **secret**, and that count is B's rather
   than the device's twice over. `RegisterStart("rp1", …)` folds every real
   credential of one relying party onto one model element, so the raw slot
   counters cannot say how many there are — and the seed is not one record among
   them: `ResetSweepSecrets`'s first arm is `KeepOpen([store EXCEPT !.seed =
   FALSE], ram)` over a `ram` that `ResetConfirmed` has already cleared, so `cred`
   and `rpent` go with the seed in the SAME step. The phase is two steps however
   many credentials B holds. `scripts/security_trace.py` keeps a small ledger of
   what B holds, updated only from the actions it has itself emitted — never read
   back from the trace.
7. `TraceSecurityBadBeta.cfg` shifts one raw retry field and is RED under R4a.
   `TraceSecurityBadAlpha.cfg` shifts α's `live` field and is RED under R4b;
   `TraceSecurityBadAlphaNoR4b.cfg` is GREEN, demonstrating that only R4b catches
   that second divergence.
   `TraceSecurityBadUvNotRqd.cfg`, `TraceSecurityBadResetWindow.cfg` and
   `TraceSecurityBadAlwaysUvArm.cfg` take one arm each out of R4c's gate rule,
   and `floors.txt` names the invariant each of them must break — a mutant that
   goes red for a defect it does not model is a kill for the wrong reason, and
   this family had one.

### R4c — the answers a model gives by disabling an action

`R4bEventConsensus` compares B's inferred outcome with the device's, and it had
two boundaries it could only answer `AMBIGUOUS`. Both were a `makeCredential`
carrying no `pinUvAuthParam`, and the reason is structural rather than a want of
cleverness: **the model expresses a refusal by DISABLING an action**, so a
refused command reaches a replay as a stutter — and a *successful* one that
stores nothing is the same stutter. `rk` is the only thing that separates them,
CTAP 2.1 §6.1.2 step 10 being the whole rule (`makecredential.rs:632-638`): a
discoverable credential still needs a token where a PIN is set, a non-discoverable
one is served on presence alone. Step 6's `alwaysUv` arm was deliberately NOT in
`McTokenlessRefused`: it refuses only where built-in UV is unavailable
(`makecredential.rs:620-628`), which would need `req.uv` and the pad's
availability recorded, and asserting it from `gate.alwaysUv` alone would be an
uncited claim the code does not make. **That argument is wrong about the rule and
the recording refuted it — see "The arm that was left out was wrong" below;** the
pad is recorded now and the arm is stated.

So the request's `rk` and whether it carried a `pinUvAuthParam` join the
recording (trace schema 6, decoded by the applet's *own* parser), B states the
gate rule over its own variables, and `R4cGateAnswers` holds the recorded outcome
to it. The line that keeps this honest is **inputs, never the answer**: the
status word is read only to REFUSE an event the rule does not reach — a
`makeCredential` refused downstream of the gate by an excludeList hit leaves the
same empty footprint, and predicting that would make R4c cry wolf on a recording
that is perfectly correct. A build that answered `PUAT_REQUIRED` where it used to
serve still produces a gate row, and B's own rule is what turns it into a
violation; driving exactly that (seq 12's outcome flipped to `0x36` in a copy of
the trace) gives `Error: Invariant R4cGateAnswers is violated`, and flipping the
refused reset's `0x30` to `0x00` gives the same on the other arm.

The reset window is the second gate and the same shape one level up. A reset
outside `RESET_WINDOW_MS` is refused, and refusing it changes nothing — so over
an already-emptied store it has the exact raw footprint of a second *successful*
wipe, and the mapper read the refusal that ends `27_reset_window` as one for as
long as it existed. `now_ms` is what separates them (`reset.rs:267`) and
`ResetGateRefuses` is `~InResetWindowGuard`, the predicate the model already
gates `ResetStart` on, read for its answer instead of its enabling.

**Where B's clock comes from is the whole of that arm's honesty.** Spending the
`Tick`s inside the out-of-window branch — the first version — made
`~InResetWindowGuard` true BY CONSTRUCTION at every reset gate boundary, so R4c's
reset arm was a constant and the check reduced to the mapper's own status test.
`clock_ticks` advances B from `now_ms` at *every* boundary instead, before the
event is mapped and whatever it turns out to be. A reset mis-read as in-window is
then forced onto a `ResetStart` the closed window disables — driven: `Deadlock
reached`, TLC exit 11, once the gate and step ratchets are lowered out of the way,
since they see the lost gate row first. A refusal whose recorded answer is `0x00`
disagrees with a B that refuses: `Error: Invariant R4cGateAnswers is violated`. Both directions are exercised: `TraceSecurityBadResetWindow.cfg` takes
B's rule out, and `the_reset_gate_carries_the_answer_the_device_gave_either_way`
holds the mapper to the other outcome.

#### The arm that was left out was wrong, and the recording proved it

`McTokenlessRefused` was `pin.set /\ rk` — step 10 alone. Step 6's `alwaysUv` arm
was deliberately excluded, on the argument above: it refuses only where built-in
UV is unavailable, so asserting it from `gate.alwaysUv` alone would be false on a
display build. **That argument is right about the display build and wrong about
the rule.** With a pad, §6.1.2 step 6.3 *upgrades* a token-less request to
built-in UV; the answer is to RECORD the pad and refuse such a boundary, not to
drop the arm. Recording it is one boolean —
`Ctap::security_trace_builtin_uv`, trace schema 4 → 5 — and
`scripts/security_trace.py` now dies on a token-less makeCredential recorded on a
build that has one, so the rule's scope is checked rather than assumed.

`tests/16_always_uv_gate.py` is the session that settles it. Measured, with
`alwaysUv` on and no pad, the device answers **PUAT_REQUIRED for both values of
`rk`** — where `pin.set /\ rk` predicts *served* for `rk` false.
`TraceSecurityBadAlwaysUvArm.cfg` is that old rule kept as a mutant, and it is
RED at exactly the boundary that refutes it: `tracePc = 50`, `gate.alwaysUv`
TRUE, `GateRk` FALSE, recorded `Rejected`, predicted `Authorized`. The direction
matches the defect the mutant models (a rule that stops refusing), which is the
half a verdict column cannot show.

The gate grid the recording now covers, and the cell it cannot:

| `pin.set` | `gate.alwaysUv` | `rk` | recorded | event |
|---|---|---|---|---|
| FALSE | FALSE | TRUE | Authorized | 5 |
| FALSE | FALSE | FALSE | Authorized | 7 |
| TRUE | FALSE | TRUE | Rejected | 19 |
| TRUE | FALSE | FALSE | Authorized | 20 |
| TRUE | TRUE | FALSE | Rejected | 26 |
| TRUE | TRUE | TRUE | Rejected | 27 |

**`pin.set` is TRUE at every gate boundary this recording holds, and the first
version of this paragraph said no correct build could make it FALSE at one. That
was wrong, and the review measured it.** The argument was that a served
discoverable registration writes a credential, so it arrives as a `RegisterWrite`
and never as the stutter a gate row is made of. It does — the *first* time.
`credential.rs:849-861` reuses the slot when `(rpIdHash, userId)` already match
and `bump_rp` is then skipped, so a RE-registration of the same user writes
nothing the snapshot can see. Driven on the emulator with no PIN: the second and
third `makeCredential rk:true` each come back `0x00` having moved only
`channel_raw`, i.e. a gate row at (`pin.set` FALSE, `rk` TRUE). A PIN-less
non-discoverable create gives the fourth cell the same way.

**The grid is six cells and the recording now carries all six.**
`tests/09_tokenless_gate_no_pin.py` is the suite that closes it — a PIN-less
registration repeated, running first in the session, before `21` sets the PIN.
It holds itself to getInfo `0x14 remainingDiscoverableCredentials` rather than to
the status: `0x00` says only that the gate served the request, and the free-slot
count staying put is what says the second `rk: true` and the non-discoverable
create stored nothing — which is what makes them gate boundaries at all
(256 → 255, then 255, then 255; measured).

**And the conjunct is falsifiable now, which is the point of recording them.**
`TraceSecurityBadPinSet.cfg` is `McTokenlessRefused` with `pin.set` forced TRUE —
a rule that forgets `makeCredUvNotRqd` and refuses a token-less discoverable
registration on a device with no PIN. It is RED on `R4cGateAnswers` at
`tracePc = 11`: `pin.set` FALSE, `gate.alwaysUv` FALSE, `GateRk` TRUE, recorded
`Authorized`, predicted `Rejected` — the second registration of the same user,
the cell that did not exist before. **The control is what makes that evidence:**
the same mutant against the pre-`09` recording is **GREEN**, replaying all 61
states — measured by regenerating the data from `git show HEAD` of the trace with
the ratchets lowered to match. A conjunct no recorded boundary can contradict is
prose, and this one was until the suite landed.

**And the pad is recorded but never varied**, which is the same shape one level
down: `builtin_uv` is `false` in all 40 events, so both refusals it feeds — the
mapper's and `load_events`' — are killed only by their unit cases and neither is
killed by the `check-assurance.sh` row. Deleting either leaves `security-trace: GREEN`
untouched; measured. The claim this file may make is therefore that the scope is
**stated and unit-tested**, not that the recording exercises it. Running the
other arm needs `tools/emu --display` with a pad and a PIN typed on it, and the
recording is produced by the emulator-suites row, where no window opens — so that
session is still unwritten and this paragraph still says so.

**What the recording could not decide either way, and now does not have to.**
A field that is `false` in every recorded byte is indistinguishable from a
constant, and `AppletHandler::security_trace_builtin_uv` — the one line the whole
arm rests on — had no test at all: the replay reads the recording, and the
recording could only ever have said `false`. It has one now
(`ctap_tests.rs`, both directions, in the ordinary `cargo test` row rather than
behind the `security-trace` feature), and it is killed by hard-wiring the
accessor to `false` AND by hard-wiring it to `true` — driven, both arms. So the
untested half is the *session*, not the plumbing.

Coverage moved with the session twice: commands 21 → 32 → **40**, steps
49 → 60 → **74**, distinct actions 21 → 22 (`ConfigOp` is new, and `09` adds no
new action — it adds the *states* two of them run in), gate boundaries
3 → 5 → **7**, AMBIGUOUS still 0. `floors.txt` carries all four, and its GREEN trace rows are now **pinned** at
`TraceSteps + 1` by `security_trace.py` rather than floored by hand — a floor is
compared with `-lt`, and `check-assurance.sh` runs the mapper without `--mutations`, so the
second GREEN row's own count was checked by nothing.

The RED rows gained a column too. A mutant can go red for a defect it does not
model, and this one did under test: flipping `MutateAlwaysUvArm` to the INVERSE
defect kept `TraceSecurityBadAlwaysUvArm.cfg` red — at the *other* gate
boundary, the one where the arm predicts a refusal that did not happen — and
`run-tlc.sh` was satisfied. `floors.txt` names the invariant each
RED trace row must break now, and the runner compares it. Repairing that found
the reason nobody had noticed: the runner's `Invariant [A-Za-z]+ is violated`
matched **no** name with a digit in it, so every `R4*` row had been printing the
raw error line in its verdict column since the day it was written.

The rules stay in `TraceSecurity.tla` and the model has the behaviour now — the
two are not the same evidence. `Next` gained `RegisterNdStart` and the
`McTokenlessGuard` disjunct at `RegisterStart`, so the carve-out is explored
EXHAUSTIVELY; R4c is what holds the seven recorded boundaries to their measured
answer. A served non-discoverable create writes nothing, so the recording cannot
tell the new action from the stutter it also permits — which is why the replay
keeps mapping these to `TraceStutter` and answering from the rule. The replay is
what made the gap visible, and the widening is what closed it.

**AMBIGUOUS is 0 and the floor now says so**, together with `@TraceSecurityGatesMin`
— without a floor on the gate boundaries R4c goes vacuous the moment a re-record
loses them, which is the failure every other ratchet in this file exists for.

### The replay had stopped following the recording, and every observer said GREEN

R4c's own falsification found it. `TraceSecurity.cfg` was GREEN over a replay that
reached **44 of 59 states**: the recorded reset ran fifteen steps past the point
where the model stopped following it, because the sweep expansion emitted one step
per live record while the seed arm empties `cred` and `rpent` with the seed. Three
things had to line up for that to read as a pass, and all three did:

* `scripts/security_trace.py` ran TLC with **`-deadlock`**, so the divergence — a
  forced step with no successor, the mechanism this whole pipeline rests on — was
  not checked at all;
* `TraceComplete` was `tracePc <= TraceSteps`, a tautology that can only catch a
  replay running PAST its evidence, never one stopping short — it is retired, and
  the obligation it read as carrying is now the runner's count check;
* the floor was 30, well under 44.

`-deadlock` is gone, the two GREEN rows are pinned at `TraceSteps + 1` rather than
floored at a third, and the runner asserts the reported distinct count directly,
because the exit code alone cannot say it. Driven, in that order: the sweep
mutation alone gives `Deadlock reached`, TLC exit 11; with `-deadlock` back it
gives `44 distinct states for 51 steps — the replay did not reach the end of the
recording`; with the count check *also* removed it is GREEN and silent, which is
the shape that shipped.

The first real replay found a fidelity defect: B consumed permissions after
makeCredential but failed to retain Rust's first-use rpId binding.
`BoundConsumedTok` is the resulting model correction. This is empirical
conformance of the recorded traffic, not a proof that unrecorded code refines B.

## The induction probes — and the one that found something

Every row above is checked over the states `Init` can REACH. TLC can answer a
stronger question with no extra tooling: run the invariant as the INIT predicate
and `Next` as the next-state relation, and a violation is a **one-step
counterexample to inductiveness** rather than to the invariant. `INIT IndInv` /
`NEXT Next` is the whole mechanism — no TLAPS, no second checker.

The runner needed one rule for it, and the first version of that rule was
inert. Such a run's successors are already initial states, so the search ends at
**depth 1**, and the generic vacuity heuristic reads that as nothing having been
enabled. Exempting `INIT` rows from the depth floor and holding them to
`states > distinct` instead looked reasonable and could never fail: with
deadlock checking on, a run where `Next` fired nothing is reported RED before the
vacuity branch is reached, so `states > distinct` is true on every run that gets
there. **Depth 1 is not the exemption — it is the claim.** Every successor
already being an initial state IS `IndInv /\ Next => IndInv'`, so an `INIT` row
is held to `depth = 1` and depth 2 reads `NOT INDUCTIVE: a step left IndInv`.
That matters because the INVARIANTS block need not carry every conjunct of
`IndInv`: without the depth rule, an `IndInv` strengthened with something the
model does not preserve comes back GREEN — driven, with `/\ ~dead`, which
`Delete` falsifies in one step: GREEN before, `NOT INDUCTIVE (depth 2)` after.
Three cases in `scripts/test_run_tlc.py`, one of them proving the rule does not
reach an ordinary `SPECIFICATION` row.

**`RSKeyBootHardening` is inductive on the arm every tier row runs.** With the
record write and the re-arm collapsed into one action — `RekeyOrderModelled =
FALSE`, which is `BootInduction.cfg` and every other `Boot*` — `TypeOK /\
MarkerNeverLies /\ TheWholeLockRides` admits 48 of the module's 108 type-correct
states, and one step from any of them lands inside: 180 states generated, 48
distinct, GREEN.

**It is not inductive under the split, in either order**, and the two failures
are different things wearing one name (`RED: MarkerNeverLies`, depth 2). Under
the order the tree shipped, `IndInv` admits the in-flight window itself and one
`WarmReset` ends it with the marker standing — the same counterexample
`Historical_BootWriteThenRearm.cfg` reaches from `Init`, one step sooner because
the probe starts inside the window. Under the re-arm-first order, whose
reachable space is GREEN, the probe instead admits `marker` still set *with* a
re-key in flight — a state `RekeyBegin` cannot produce, because it clears the
marker before it opens the window. So that arm names a missing conjunct of
`IndInv` and not a defect, which is the answer an induction probe is for.
`IndInv` was not strengthened to say so: it is the shipped invariant set, and
the split has no tier row to be inductive for.

**`RSKeyStore` is not, and the counterexample named the missing conjunct.** The
first run came back RED on `NoRecordLostToMetaWrite` in two states:

```
State 1  metaAbsent = TRUE   meta = [a |-> FALSE, b |-> TRUE]
State 2  MetaAdd("a")        meta = [a |-> TRUE,  b |-> FALSE]
```

The cache says `EF_META` is absent while `b`'s record stands. Nothing in
`TypeOK` or the four invariants forbids that state, and from it `MetaAdd` does
exactly what the shipped code does — trusts the cache and rebuilds the blob from
empty (`fs.rs:917`), losing `b`. This is SEC-STORE-004's damage arriving from a
STATE rather than from the step that made the cache lie, and the model had no
way to say the cache is honest. One conjunct fixes it:

```tla
CacheHonest == metaAbsent => \A f \in Fids : ~meta[f]
```

and `StoreInduction.cfg` is then GREEN over 1000 admitted states (11 460
generated). **That is the probe's whole worth: it named a state fact the model
relies on and never stated.** `CacheHonest` is `SEC-STORE-005` now, checked on
the reachable states by `Store.cfg` as well — an induction step without
`Init => IndInv` proves nothing — and that costs nothing: 364 distinct, the same
number as before.

**One mutant probe per module, and the reason is that the rest would be
ceremony.** `Init` satisfies `IndInv` in both modules, so reachable states are a
subset of the ones the probe starts from: any defect its `*Solo_` twin catches,
the induction row catches too. The implication runs the other way from what one
would want — the induction rows fire on a SUPERSET of their twins' conditions, so
they cannot see a mutant that has stopped firing, which is exactly what
`floors.txt`'s verdict column exists for. Measured: delete `Put` from `Next` and
`StoreSolo_BugCacheFaultAsAbsent` correctly goes GREEN-when-RED-was-expected while
the induction row stays RED and notices nothing. So one row per module, to show
the INIT/NEXT wiring can go red at all; the `*Solo_` rows carry the defects.

Both probes pin `PowerOnClearsScratch2` cleared. What they vary is the state, not
the hardware assumption — that is the carry arm's job, one section up.

Two things fell out beside it. `"NoFalseAbsent"` was a member of `InvNames` that
**no step ever wrote** — `NoFalseAbsent` is structural and needs no ghost slot —
so `viol`'s domain carried a name nothing records, doubling the probe's initial
set for nothing. Removing it left `Store.cfg` bit-identical at 3825 states and
364 distinct — that round's pair; `Delete`'s faulted step has since taken the
generated count to 4185 — which is what says it was never reachable. And the
floor comment for that row still said 272, from before `metaAbsent` joined the
module.

**The TLAPS question, answered by measurement the way Verus was.** Not now. The
one result a deductive prover would have been bought for — an inductive
invariant, independent of reachability — TLC produced for both modules in a
second, and the useful half was the counterexample, which is what a model checker
gives and a prover does not. What TLAPS would add is the unbounded scope, and
`formal/scopes.txt` records that no mutant in the roster probes above two
anywhere; buying an unbounded proof before the bounded one is exercised at three
is paying for the wrong thing first.

## What now catches a run nobody watched

That `VACUOUS` rule was one heuristic and a **reporting** guard: it printed a
word and returned 0, and it only sees the collapse all the way to nothing. Six
things stand between this model and a pass it did not earn now, and each is
mutation-tested rather than argued.

**1. `tla-lint.py`, before TLC runs at all.** Two traps that leave a spec
well-formed and a run GREEN, caught at the source:

| Check | The trap | Mutation test |
|---|---|---|
| precedence | `x' = e /\ y` parses as `(x' = e) /\ y`, so an assignment becomes an extra guard | the parentheses taken back out at both SELECT actions and at `PgpSetPwStatus` — **3 of 3** caught |
| pinned | a variable assigned in a branch while the action's own **top-level** `UNCHANGED` names it, which disables the action wherever it would change anything | `CardReset`, the one live site, found by running it |

A branch-local `UNCHANGED` is the legitimate IF-branch pair and is not flagged;
the four such hits in both modules are silent. `run-tlc.sh` exits 2 rather than
check a spec the lint rejects.

**2. A floor per configuration** (`floors.txt`), because a GREEN that got
*smaller* is the same failure with a survivor. The floor sits near a third of the
measured count — this model has legitimately shrunk 23% in one round, so a pin
would be noise — and a GREEN below it is reported `FLOOR` with a non-zero exit.

**3. A measured minimum per scope constant** (`scopes.txt`), because the two
guards above both watch the *search* and neither watches the CONSTANTS the
search runs over. A configuration can sit far above its floor, fire every action
and still be blind, because the domain it quantifies over is too small to hold
the defect. Measured on this tree, three of the fifty-three mutants are GREEN one
element below the shipped scope:

| Mutant | GREEN at | RED at | Why it needs the second element |
|---|---|---|---|
| `BugCmWalkIgnoresChannel` | `Channels = {c1}`, 43 M+ distinct, no counterexample | `{c1,c2}` | the credential walk it hijacks has to belong to somebody else |
| `BugContIgnoresChannel` | `Channels = {a}` | `{a,b}` | the same shape at the reassembler: one channel owns the transaction, one splices |
| `BugMetaAddDropsOnFault` | `Fids = {a}` | `{a,b}` | one FID to `meta_add`, one whose record must survive it |

Nothing stopped those domains being narrowed to a singleton before this file —
and `Fids`, `Channels` (transport) and `Caps` were not even configuration
constants; they were literals inside the modules, so no configuration *could*
have said what scope it ran at. `scripts/scope_gate.py` derives which constants
exist, which module owns each configuration and what each one assigns; two
columns are written by hand, the minimum and **the invariant it was measured
against**, because a minimum only binds configurations that check that
invariant. `Fairness.cfg` is in the safety tier, runs one channel deliberately
and checks `OpAdvancesIsOneActivity`; holding it to a number measured on
`NoAuthorizationBypass` would be a red for the wrong reason.

What the profile also says, and it is not flattering: **every one of the thirty
security configurations fires with a single relying party**, including both
registration-order mutants. The module asks for `RPs >= 2` "to exercise rpId
binding" and no mutant in the roster backs that. The record says 1 rather than
repeating the claim. Above two, nothing in the roster probes at all — a minimum
equal to the shipped value means "nothing here looks higher", never "higher is
safe".

**4. An expected verdict per configuration**, which catches the other silent
pass: a mutant that stops firing. `BugSetPinKeepsPpuat` explored **40 459 667
states without a counterexample** after a fix made its defect unreachable, and
the only thing that noticed was a human reading the matrix. Every `Mut_*`,
`Solo_*` and every module's mutant/solo rows must be RED; every named baseline
(`Shipped`, `Seams`, `Store`, `Lattice`, `Policies`, `Admin`, `Display`, `Boot`,
`Transport`) plus `Fairness` and `Liveness` must be GREEN. `run-tlc.sh` exits 1
on any row that is not.

Measured end to end on E164 itself, with the parentheses taken back out:

| Net | Verdict | Exit |
|---|---|---|
| `tla-lint.py` | 2 findings, named by line | **2** |
| floor + expectation, with the lint hook removed so nothing else can see it | `VACUOUS: nothing was enabled  !! expected GREEN` | **1** |
| the tree as it stood when E164 happened | `GREEN` | 0 |

And on E171's shape, a mutant config with its switch turned off:
`GREEN … !! expected RED`, exit 1.

Those cases are no longer only a dated experiment. `scripts/test_run_tlc.py`
feeds controlled TLC output through the real runner and its real floors on
every merge gate. It keeps the four roadmap corruptions (broken jar, missed
Solo invariant, one-state VACUOUS and a muted Mut switch), plus direct RED and
FLOOR cases; each must produce its named non-zero verdict. Four more cases hold
the runner against a **holed** log, because `-a` fixed at one reader while a
sibling reads the same file the same way is the defect moved: the three fields,
a RED row's invariant name, the `COVERAGE=1` dead-action reader, and the hole
itself — the stand-in re-truncates its own log mid-run and the result must carry
no NUL.

TLC's own scratch had the same shape one level down. It names its metadir after
the current second, a run refuted in its initial state exits without removing
that directory, and the runner starts the next configuration straight away — so
a configuration that began in the same second was refused before it checked
anything, and its row printed `RED:` with no reason. Every row gets a directory
of its own under one fresh root in `states/` now, and the root goes when the
runner exits. The stand-in treats its metadir the way the pinned jar was measured
to, between two runs and between the rows of one tier, and each part of the fix
is cut out once to watch its case fall.

`floors.txt` also carries the **per-config heap**. `Liveness.cfg` runs out of
memory at the 4 GB default *after* its state search completes, which had left
`./run-tlc.sh all` reporting a red row for a property that is true.

**5. The configurations against their generator** (`scripts/config_gen_gate.py`,
the `generated TLC configs` row). 209 of the 210 `.cfg` files open with
"Generated by formal/gen-configs.sh -- do not edit by hand", and until that row
nothing made the sentence true. Two edits were silent, and the first was
measured by a reviewer, not imagined: **delete all three
`BootCarryMut_*.cfg` and every gate row stays green**, because
`assurance_gate.check_tiers` compares what `run-tlc.sh --tiers` lists against
what `formal/` holds — and the tiers name whole families with `ls`, so `tiered`
and `present` shrink together. Flipping a constant inside a generated file was
equally silent. The row regenerates into a temp directory and diffs, which is
why `gen-configs.sh` now takes an output directory; a missing file, a
hand-edited file and a generator changed without regenerating are one finding
here, because all three mean the committed matrix is not the one the generator
describes. Falsified through the row itself, exit codes taken with no pipe:

| Mutation | What the row said | Exit |
|---|---|---|
| the tree as it stands | `267 generated configuration(s) reproduce byte-for-byte, 1 hand-written` | 0 |
| one `BootCarryMut_*.cfg` deleted | `… writes it and formal/ does not have it` | **1** |
| `MaxWeak = 2` → `1` inside one generated file | `differs … line 5: generator writes '    MaxWeak = 2', the tree has '    MaxWeak = 1'` | **1** |
| the same edit made in the *generator* instead | 13 rows `differs …` — every `Boot*` configuration | **1** |
| a new family emitted, nothing regenerated | `BootProbe.cfg: … runs nothing` | **1** |
| an unregistered `.cfg` added by hand | `neither generated nor registered hand-written` | **1** |
| `TokenExport.cfg` (the one hand-written file) deleted | `registered hand-written but no such file — stale entry` | **1** |
| `TokenExport.cfg` given the generated header | `tells its next reader not to edit the one file they may` | **1** |
| the generator made to die mid-run | `formal/gen-configs.sh exited 1: <its stderr>`, and nothing else | **1** |
| the generator made to write nothing | `wrote 0 configurations, under the floor of 100` | **1** |
| the header rewritten in the generator, tree regenerated to agree | 200 rows `writes it without the … header` | **1** |
| `TokenExport.cfg` generated as well as carved out | `registered hand-written but … writes it` | **1** |
| one generated file rewritten with CRLF | `line 1: …` — bytes, not decoded text | **1** |
| its final newline removed | `every line they share is equal; … 12 part(s) … 11` | **1** |

The last four are the first review's, and the first two of them are the family
this tree keeps shipping: **the header rule ran in one direction only.** The row
is named after making "do not edit by hand" true and it asked that question of
the ONE hand-written file, never of the 204 — rewrite the generator's header,
regenerate, and every configuration stopped telling its reader anything while the
row said ok. The `HAND_WRITTEN` docstring promised both directions and the second
was not implemented at all. Neither was reachable from the ten cases above,
because each of those mutates the *tree* and both of these live in the generator.

What it deliberately does not catch: a family deleted from `gen-configs.sh`
*and* from `formal/` in one commit. That is a visible diff in the file whose
whole content is the roster, and a guard cannot tell a deletion from a decision.
And it says nothing about `floors.txt`, which carries two of the five defences
above — flip `Mut_*.cfg RED` to `GREEN` there and every mutant row's expectation
is disarmed with no gate row the wiser. That is the largest remaining instance of
this family in `formal/`, measured by the same review, and it wants a guard of
its own rather than a rule bolted onto this one.

### And the citations the row did not read — 19 of 42

`scripts/citation_gate.py` held the `formal/` pages and nothing else, and the
same claim is written twice in this tree. The three token-gate call sites are
cited on `formal/README.md` **and** in the Kani proof headers that drive them,
and only the gated copy had followed the code:

| Call site | `formal/README.md` | `state_kani.rs` / `credmgmt_kani.rs` | out by |
|---|---|---|---|
| getAssertion's UV gate | `getassertion.rs:452-455` | `376`–`379` — the zero-length-probe error mapping | 8 |
| authenticatorConfig's gate | `config.rs:245-247` | `222-224` — a comment about `pinUvAuthProtocol: 0` | 21 |
| credentialManagement's gate | `credmgmt.rs:300`, the item | `277` — the doc comment line `/// has been located.`, repaired to `284`, the condition | 7 |

The worst was 79: "the dispatch prologue every CBOR command runs first
(`lib.rs` line 207)" pointed at `out[0] = CTAP2_OK;`, the response *epilogue*. Read by
hand against the code, the 42 code citations came out **13 correct, 9 with a
drifted endpoint, 1 unresolvable by construction** (a line number with no
filename in front of it, which no rule can bind) **and 19 naming something the prose was never
about**. All 29 are re-pointed; the gate reads them now.

A second review round found four more of the same family, and two of them were
in the thirteen this pass had called correct: `state.rs` lines 327-332 and
355-359 open on the last line of the *previous* field's doc comment,
carry the wrong field's declaration, and stop before the one their sentence
names. The oracle that found them is worth keeping — *first cited line is a
comment whose predecessor is also a comment, and the last is a comment whose
successor is also a comment* — it flagged three of the 42 and two were real.
Repaired to `329-335` and `357-361`. The other two are outside the read set and
were rotted anyway: `docs/guides/fips.md` cited the RSA-1024 **import** gate
~355 lines off (a `drop_slot_meta` doc comment), and
`assurance/assumptions.toml` named `pin_lock.rs` line 52, the `Refines` line,
for a write two lines below it.

The code half is **derived**, not named: any tracked `.rs` under `crates/`,
`firmware/` or `fuzz/` that cites by line is a page, so the next proof header
does not have to be added to a tuple to be checked. What ratchets it is the same
lock the model pages use — a page that stops being read turns every entry it had
into a named orphan — and `CODE_PAGES_FLOOR` catches the derivation finding
nothing at all. Deliberately outside: `CHANGELOG.md`, whose entries cite the tree
as it stood and **must** be allowed to rot; the guard's own fixtures, which name
files that exist only inside a fixture; and `docs/guides/fips.md`, which writes
`piv/keygen.rs` line 48, a path fragment that resolves to nothing.

**6. The verdict registry itself** (`scripts/verdict_gate.py`, the `TLA verdict
registry` row). Everything above is read by `run-tlc.sh`, and `run-tlc.sh` is run
by the weekly safety tier and by nothing else — so `floors.txt` could be weakened
on a Monday and no gate would say so until Sunday. Two narrower layers did reach
it: `security_trace.py --check-data` reads the `TraceSecurity*` verdict entries
and the `@TraceSecurity*` ratchets, and `test_run_tlc.py` drives the real runner
against a fake TLC. Measured, they name **two** of this file's 25 wildcard
families — `Mut_` and `Solo_`, because the fixture happens to spell
`Mut_BugResetGatesFirst.cfg` — which left **23 families and 102 of the then-192
configurations** with no cheap witness at all. Falsified before the row was
written: `SeamMut_*.cfg RED` → `GREEN`, and `./scripts/check.sh` passed all 98
rows and printed `ALL CHECKS PASSED`.

Nothing in the row is a list, because a list is what goes stale. **The verdict
comes from the configuration's own CONSTANTS**: a file switching a
`Bug*`/`Mutate*` constant on is a mutant and owes RED, unless a `Check*` observer
is switched off — which is exactly what makes `TraceSecurityBadAlphaNoR4b.cfg` a
GREEN control rather than a mutant that stopped firing. **Solo-style is read off
the INVARIANTS block**, not off the `Solo_` in a filename: a configuration
checking ONE invariant says which defect its RED describes, and a multi-target
one borrows that from the sibling running the same switches — so flipping
`SeamSolo_*.cfg` to GREEN leaves all fourteen `SeamMut_*` REDs unattributable and
says so. `TraceSeamsBad.cfg` is the one carve-out, registered with its reason:
its divergence lives in `TraceSeamsBad.tla` rather than in a switch, and TLC
refuses the replay by DEADLOCK, which names no invariant.

**And `run-tlc.sh`'s own reader is held to the names this file gives it.** The
`Invariant [A-Za-z]+ is violated` that could not match a digit is a static
disagreement between two files, so narrowing it back names all seven rows it
would blind. A floor is compared with the newest committed registry whose bytes
differ from the working tree's, never with `HEAD`: on a clean checkout — which is
every CI run — `HEAD` *is* the working tree, and every floor would compare equal
to itself.

| Mutation | What the row said | Exit |
|---|---|---|
| the tree as it stands | `267 configuration(s) held to 68 entries (26 wildcard families covering 225), 6 ratchets, 1 exempt, 1 counterfactual repair(s)` | 0 |
| `SeamMut_*.cfg` `RED` → `GREEN` | `… requires GREEN, but the configuration switches BugAdminOpensKeyOps on and so owes RED` | **1** |
| the `SeamSolo_*.cfg` row deleted | `no verdict entry in formal/floors.txt and no registered exemption` | **1** |
| a broader `SeamMut*` laid above it | `` `SeamMut_*.cfg` never decides anything: … `SeamMut*` matches 19 configuration(s) first `` | **1** |
| a second, disagreeing `Shipped.cfg` row | `both match it and disagree (('RED', None, None) against ('GREEN', 36206318, None))` | **1** |
| `Mut_*.cfg` given a floor | `RED with a floor of 5000 — a counterexample search halts at the first violation` | **1** |
| a RED naming an invariant its configuration does not check | `expects RED at NoOrphanedMetadata, which the configuration does not check` | **1** |
| a RED attributed to `TypeOK` | `which every configuration checks and no mutant targets — that attributes the RED to nothing` | **1** |
| a RED attributed to a temporal property | `` names the property EveryWalkCloses; … reads `Invariant … is violated` and nothing else `` | **1** |
| `TraceSeamsBad.cfg` `RED` → `GREEN`, the one carve-out | `the carve-out exempts the derivation, not the verdict` | **1** |
| `Shipped.cfg` floored at 1 | `GREEN floored at 1, under the 2 the runner already refuses as VACUOUS` | **1** |
| `Store.cfg` floor 121 → 30 | `floor 121 -> 30 with no justification — add \* floor-decrease: …` | **1** |
| the same, with the marker beside it | the summary — a re-measurement is allowed, saying nothing about it is not | 0 |
| `@TraceSecurityGatesMin` 7 → 6 | `floor 7 -> 6 with no justification` | **1** |
| `@TraceSecurityAmbiguousMax` 0 → 1 | `floor 0 -> 1 with no justification` — a `Max` is the same ratchet upside down | **1** |
| all six `@` ratchet lines deleted | `recorded at 22 in the committed registry and gone from this one — a deleted ratchet is the largest decrease there is` | **1** |
| an orphaned row | `` `Gone_*.cfg` matches no configuration in formal/ `` | **1** |
| a remark typed after the invariant name | `` names R4cGateAnswers  and a remark, which … `[A-Za-z][A-Za-z0-9_]*` cannot read `` | **1** |
| the file saved with CRLF endings | `` carries a CR, and … reads a floor of `200\r` as an integer error `` | **1** |
| a row carrying a character class | `` `Boot[MS]*.cfg` … a shell `case` expands and this row resolves as a literal `` | **1** |
| `Boot.cfg` carrying `BugMarkerBeforeScrub = TRUE  \* E-arm kept` | `requires GREEN, but the configuration switches BugMarkerBeforeScrub on and so owes RED` | **1** |
| the same value wrapped onto the next line | the same, naming the same switch | **1** |
| a switch value that is neither `TRUE` nor `FALSE` | `` = '1', which is neither TRUE nor FALSE — whether the defect is switched on cannot be derived `` | **1** |
| a shipped fix taken back out of a GREEN configuration | `takes FixPpuatRequiresPin off the arm Shipped.cfg ships it on — a fix taken back out is the defect it closed` | **1** |
| a directory named `*.cfg` in `formal/` | `a formal/*.cfg entry that is not a regular file` — a report, where it used to be an `IsADirectoryError` | **1** |
| a committed registry that parses to nothing | `parses to no rows and no ratchets, so no floor could be compared with anything` | **1** |
| three trailing spaces after an invariant name | the summary — `read` strips them off the last field, and so does this | 0 |

**Six of those rows are review findings, not design.** An adversarial pass over
the finished guard mutated its rules one at a time and drove the whole table:
26 of 32 mutations died, and the six that lived were the holes. The carve-out
`continue` skipped the verdict comparison as well as the derivation, so
`TraceSeamsBad.cfg` — the one row singled out for attention — was the only RED in
the file that could be turned GREEN with the row happy. `read_text` folds
`\r\n`, and a CRLF `floors.txt` makes `[ "$distinct" -lt "200\r" ]` an integer
error, which bash reads as false and every floored row falls through to GREEN —
so the audit asks the bytes. `test_a_red_row_given_a_floor_is_rejected` asserted
`[…] == problems`, which is `[] == []` when the rule is gone. That is guard hole
six of six, caught before it shipped rather than after.

**A second adversarial pass then refused the row**, and its blocker was in the
centrepiece: the verdict was derived with `value == "TRUE"`, and two TLA+-legal
spellings defeat that — a trailing `\*` comment and a value wrapped onto the next
line. Measured end to end against real TLC, not read off the source: `Boot.cfg`
carrying `BugMarkerBeforeScrub = TRUE  \* E-arm kept` gave `run-tlc.sh`
`RED: MarkerNeverLies … !! expected GREEN` while this row printed
`ok — 191 configuration(s)` and exited 0 — a defect switched on in a **baseline**
configuration, passing the merge gate and dying six days later. Routed through
`gen-configs.sh` instead of edited by hand, `config_gen_gate.py` stayed green
too, so nothing else was a backstop. A switch value that is neither `TRUE` nor
`FALSE` is a finding now rather than a shrug, because "not TRUE means not armed"
is what failed, and it failed silently by construction. The fold has a boundary
of its own: reading `Name =` as a continuation of the line above folds two
constants into one, which reports the WRONG switch where a switch sits above it
and reports NOTHING where a size does.

The same pass found the row's exit code held by nothing — every case called
`audit()`, so `run()` returning 0 with all fourteen findings printed survived the
whole table — the `Fix*` exclusion unlisted, a directory named `*.cfg` raising
instead of reporting, trailing whitespace after an invariant name producing two
findings about a row the runner reads correctly, and `MIN_FLOOR`'s justification
false for the two induction probes, whose `distinct < 2` check `run-tlc.sh`
guards with an `elif` they never reach.

241 cases in `scripts/test_verdict_gate.py`, and the families they run over are
**derived** from `floors.txt` rather than listed — which is the whole difference
from the layer that covered two of them by accident. `RED`→`GREEN`, a deleted
row, a masking wildcard and a wrong-reason RED each run on all 25 families **and
on the ten exact RED rows**, which had had none of the four; the floor arms run
on all 26 subjects that carry one, in both directions, because a guard that
refuses a legitimate re-measurement is deleted the first week a model shrinks.
Four more cases run the script itself over a throwaway git checkout, because an
exit code is the only thing `check-assurance.sh` reads.

What it deliberately does not catch: which of several invariants a configuration
checks a mutation actually breaks. Swap `R4cGateAnswers` for
`R4bAlphaMatchesGamma` on a row whose configuration checks both and this stays
green — only a run tells those apart, and the weekly matrix is that run. What
closes here is the cheap half: the registry is no longer weakenable in the six
days between two of them.

### And the dead-action check, which is the vacuity question

An action that never fires makes every clause guarding it free — the same
question `kani::cover!` answers on the Kani side, and one this page has been
promising to re-run since the model had 41 actions. `COVERAGE=1 ./run-tlc.sh
<cfg>` asks TLC for the per-action firing counts and refuses on a zero:

```console
$ COVERAGE=1 ./run-tlc.sh Seams.cfg
run-tlc: DEAD ACTION in Seams.cfg -- never fired: NeverEnabled
```

Mutation-tested both ways on the seam module: an action written to be
unreachable is named and the run exits 1; the module as it stands fires **22 of
22** and exits 0 (re-measured once `PgpKeyOpRefused` made it 22; it was 20
before `0f71fdb`). It is opt-in because coverage costs wall clock — and that is
now a measured price rather than a reason not to pay it. `COVERAGE=1
./run-tlc.sh Shipped.cfg` swept the FIDO module's 77.6 M states on 2026-08-26 in
**2804 s against the plain run's 2034 s**, GREEN over the same 986 836 197
generated and 77 563 872 distinct, and its final coverage report is **`Init` and
every one of the 53 actions firing**. The three the token-less registration added
are among the busiest — `RegisterNdStart` at 2 800 743 distinct of 11 677 920
generated — and `RegisterNdRefused` contributes 0 distinct off 7 785 280 firings,
which is what a `0:N` row means and is not the `N:0` the dead-action check
refuses. The quietest is still `ResetFinish` at 3 456
generated for 2 distinct; nothing in the module is free. Read the FINAL report
and not an intermediate one — TLC prints EIGHT here now, and the early ones are
partial counts that look like a quieter action. That warning was paid for twice:
a first attempt at this sweep was cut off at 51 M of 77.6 M and left five such
reports in the log, every one of which would have read as a finished measurement.
The sweep is not a CI row: at
38% on top of the tier's longest configuration it belongs where `liveness` does.

### A bit-identical count is only the signature when *generated* rises

The strongest evidence in three rounds of this exercise has been "the reachable
state count did not move" — and this round it produced a false positive, which is
worth more than another true one. `~(gate.alwaysUv /\ ~pin.set)` removed came
back at 813 099 753 generated / 61 215 504 distinct — that round's 3 : 2 /
no-symmetry pair — identical in **both** numbers. That is a conjunct that removed
**zero transitions** — redundant, not unwatched.

The two real findings are identical in *distinct* and higher in *generated*:
`LocalCeremonyStart` +39.7 M, `PgpSetPwStatus` +280. So the rule is: **equal
distinct with more generated** means the mutant took steps nobody recorded;
**equal distinct with equal generated** means the mutant took no step at all.
Reading the distinct column alone would have scored the inert conjunct as the
strongest result in the set.

## Traceability — measured, not asserted

One property should be greppable from its model to the Rust that owns it, the
mutants that challenge it, and every stronger evidence layer that exists. The
registry stores only the requirement; `scripts/assurance_gate.py` derives the
evidence columns and validated cross-model support edges below on every gate run.

<!-- assurance-table:start -->
<!-- Generated by scripts/assurance_gate.py --write-readme; do not edit. -->
| ID | Property | Status | Model | Support | Rust | Mutants | Co-refuted | Kani | Fuzz | Runtime |
|---|---|---|---|---|---:|---:|---:|---:|---:|---:|
| `SEC-REF-001` | `R1sTokenStateRefinement` | MODELLED-ONLY | `RSKeyTokenRefinement` | — | 0 | 0 | 0 | 0 | 0 | 0 |
| `SEC-REF-002` | `R1oTokenOutcomes` | MODELLED-ONLY | `RSKeyTokenRefinement` | — | 0 | 0 | 0 | 0 | 0 | 0 |
| `SEC-REF-003` | `R1oOutcomeCoverage` | MODELLED-ONLY | `RSKeyTokenRefinement` | — | 0 | 0 | 0 | 0 | 0 | 0 |
| `SEC-REF-004` | `R4bEventConsensus` | MODELLED-ONLY | `TraceSecurity` | — | 0 | 0 | 0 | 0 | 0 | 0 |
| `SEC-REF-005` | `NoAuthorizationBypassA` | MODELLED-ONLY | `RSKeyTokenGate` | — | 0 | 0 | 0 | 0 | 0 | 0 |
| `SEC-REF-006` | `RequiredGateAgreesWithRelation` | MODELLED-ONLY | `RSKeyTokenGate` | — | 0 | 0 | 0 | 0 | 0 | 0 |
| `SEC-FIDO-001` | `NoAuthorizationBypass` | BOUNDED | `RSKeySecurityState` | — | 2 | 12 | 12 | 4 | 0 | 0 |
| `SEC-FIDO-002` | `NoCrossTransportTouchConsumption` | BOUNDED | `RSKeySecurityState` | — | 2 | 5 | 5 | 2 | 0 | 0 |
| `SEC-FIDO-003` | `NoTokenAfterInvalidation` | BOUNDED | `RSKeySecurityState` | — | 3 | 7 | 6 | 2 | 1 | 0 |
| `SEC-FIDO-004` | `NoAccessibleSecretWithoutGate` | MODELLED-ONLY | `RSKeySecurityState` | `RSKeyStore` | 2 | 2 | 2 | 0 | 0 | 0 |
| `SEC-FIDO-005` | `NoUnmanageableCredential` | MODELLED-ONLY | `RSKeySecurityState` | `RSKeyStore` | 3 | 3 | 3 | 0 | 0 | 0 |
| `SEC-FIDO-006` | `ResetNeverWeakensSurvivingState` | BOUNDED | `RSKeySecurityState` | — | 3 | 3 | 3 | 1 | 1 | 1 |
| `SEC-FIDO-006A` | `ResetKeepsThePinGate` | BOUNDED | `RSKeySecurityState` | — | 1 | 1 | 1 | 1 | 1 | 1 |
| `SEC-FIDO-006B` | `ResetKeepsTheAlwaysUvGate` | BOUNDED | `RSKeySecurityState` | — | 1 | 1 | 1 | 1 | 1 | 1 |
| `SEC-FIDO-006C` | `ResetKeepsTheBackupSeal` | BOUNDED | `RSKeySecurityState` | — | 1 | 1 | 1 | 1 | 1 | 1 |
| `SEC-FIDO-007` | `RamNeverOutlivesFlashSeed` | MODELLED-ONLY | `RSKeySecurityState` | — | 2 | 1 | 1 | 0 | 0 | 0 |
| `SEC-FIDO-008` | `NoLiveTokenWithoutPinRecord` | MODELLED-ONLY | `RSKeySecurityState` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-FIDO-009` | `OpAdvancesIsOneActivity` | MODELLED-ONLY | `RSKeySecurityState` | — | 0 | 1 | 0 | 0 | 0 | 0 |
| `SEC-FIDO-L01` | `EveryOpQuiesces` | MODELLED-ONLY | `RSKeySecurityState` | — | 0 | 1 | 0 | 0 | 0 | 0 |
| `SEC-FIDO-L02` | `EveryWaitReleases` | MODELLED-ONLY | `RSKeySecurityState` | — | 0 | 1 | 0 | 0 | 0 | 0 |
| `SEC-FIDO-L03` | `EveryWalkCloses` | MODELLED-ONLY | `RSKeySecurityState` | — | 0 | 1 | 0 | 0 | 0 | 0 |
| `SEC-TRACE-001` | `R4aRawRefinesB` | MODELLED-ONLY | `TraceSecurity` | — | 0 | 0 | 0 | 0 | 0 | 0 |
| `SEC-TRACE-002` | `R4bAlphaMatchesGamma` | MODELLED-ONLY | `TraceSecurity` | — | 0 | 0 | 0 | 0 | 0 | 0 |
| `SEC-TRACE-004` | `R4cGateAnswers` | MODELLED-ONLY | `TraceSecurity` | — | 0 | 0 | 0 | 0 | 0 | 0 |
| `SEC-SEAM-001` | `NoStatusOutsideItsSelection` | MODELLED-ONLY | `RSKeyAppletSeams` | — | 1 | 7 | 6 | 0 | 0 | 0 |
| `SEC-SEAM-002` | `NoStatusAfterARefusedAuth` | MODELLED-ONLY | `RSKeyAppletSeams` | — | 1 | 2 | 2 | 0 | 0 | 0 |
| `SEC-SEAM-003` | `NoKeyOpOnTheAdminStatus` | MODELLED-ONLY | `RSKeyAppletSeams` | — | 1 | 12 | 10 | 0 | 0 | 0 |
| `SEC-SEAM-004` | `ReselectPreservesAccessStatus` | MODELLED-ONLY | `RSKeyAppletSeams` | — | 1 | 2 | 2 | 0 | 0 | 0 |
| `SEC-SEAM-005` | `ExemptRefusalPreservesStatus` | MODELLED-ONLY | `RSKeyAppletSeams` | — | 1 | 2 | 2 | 0 | 0 | 0 |
| `SEC-SEAM-006` | `AccessCodeRemovalNeedsTheCode` | MODELLED-ONLY | `RSKeyAppletSeams` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-STORE-001` | `NoOrphanedMetadata` | MODELLED-ONLY | `RSKeyStore` | — | 1 | 2 | 2 | 0 | 0 | 0 |
| `SEC-STORE-002` | `NoFalseAbsent` | BOUNDED | `RSKeyStore` | — | 1 | 2 | 2 | 3 | 0 | 0 |
| `SEC-STORE-003` | `NoRecordLostToMetaWrite` | MODELLED-ONLY | `RSKeyStore` | — | 1 | 3 | 1 | 0 | 0 | 0 |
| `SEC-STORE-004` | `NoFalseMetaAbsent` | MODELLED-ONLY | `RSKeyStore` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-STORE-005` | `CacheHonest` | MODELLED-ONLY | `RSKeyStore` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-STORE-006` | `NoSilentOrphan` | MODELLED-ONLY | `RSKeyStore` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-LAT-001` | `NoAuthWhenBlocked` | MODELLED-ONLY | `RSKeyRetryLattice` | — | 2 | 1 | 1 | 0 | 0 | 0 |
| `SEC-LAT-002` | `WrongAttemptIsCharged` | MODELLED-ONLY | `RSKeyRetryLattice` | — | 2 | 1 | 1 | 0 | 0 | 0 |
| `SEC-LAT-003` | `BudgetRisesOnlyWithItsSecret` | MODELLED-ONLY | `RSKeyRetryLattice` | — | 2 | 9 | 9 | 0 | 0 | 0 |
| `SEC-LAT-004` | `CountWithinMaximum` | MODELLED-ONLY | `RSKeyRetryLattice` | — | 1 | 2 | 2 | 0 | 0 | 0 |
| `SEC-POL-001` | `PivOperationNeedsSlotPolicy` | MODELLED-ONLY | `RSKeyAppletPolicies` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-POL-002` | `PivAlwaysSpendsFreshness` | MODELLED-ONLY | `RSKeyAppletPolicies` | — | 1 | 2 | 2 | 0 | 0 | 0 |
| `SEC-POL-003` | `AttributeChangeInvalidatesTheKey` | MODELLED-ONLY | `RSKeyAppletPolicies` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-POL-004` | `OathCredentialNeedsItsGates` | MODELLED-ONLY | `RSKeyAppletPolicies` | — | 1 | 2 | 2 | 0 | 0 | 0 |
| `SEC-POL-005` | `OtpSlotMutationNeedsItsCode` | MODELLED-ONLY | `RSKeyAppletPolicies` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-POL-006` | `OtpCounterNeverRepeats` | MODELLED-ONLY | `RSKeyAppletPolicies` | — | 1 | 4 | 4 | 0 | 0 | 0 |
| `SEC-ADM-001` | `AdminSurfaceAlwaysReachable` | MODELLED-ONLY | `RSKeyAdminSurface` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-ADM-002` | `PrivilegedOpNeedsPresence` | MODELLED-ONLY | `RSKeyAdminSurface` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-ADM-003` | `DisableSetSurvivesLockWrite` | MODELLED-ONLY | `RSKeyAdminSurface` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-ADM-004` | `DisabledAppletNeverDispatches` | MODELLED-ONLY | `RSKeyAdminSurface` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-DISP-001` | `ConfirmNamesTheOperation` | MODELLED-ONLY | `RSKeyTrustedDisplay` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-DISP-002` | `StaleTouchApprovesNothing` | MODELLED-ONLY | `RSKeyTrustedDisplay` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-DISP-003` | `OnlyAllowConfirms` | MODELLED-ONLY | `RSKeyTrustedDisplay` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-BOOT-001` | `MarkerNeverLies` | MODELLED-ONLY | `RSKeyBootHardening` | — | 1 | 2 | 2 | 0 | 0 | 0 |
| `SEC-BOOT-002` | `TheWholeLockRides` | MODELLED-ONLY | `RSKeyBootHardening` | — | 1 | 1 | 1 | 0 | 0 | 0 |
| `SEC-TRANS-001` | `NoCrossChannelSplice` | BOUNDED | `RSKeyTransport` | — | 1 | 1 | 1 | 2 | 0 | 0 |
| `SEC-TRANS-002` | `NoSequenceGap` | BOUNDED | `RSKeyTransport` | — | 1 | 1 | 1 | 1 | 0 | 0 |
| `SEC-TRANS-003` | `NoBufferOverrun` | BOUNDED | `RSKeyTransport` | — | 1 | 1 | 1 | 1 | 0 | 0 |
| `SEC-RISK-001` | `PerDeviceAttestationCertIsACorrelationHandle` | ACCEPTED-RISK | — | — | — | — | — | — | — | — |
| `SEC-RISK-002` | `FlashSnapshotRollsBackPinRetries` | ACCEPTED-RISK | — | — | — | — | — | — | — | — |

### Workspace coverage ledger — generated

| Crate | Class | Model / evidence | Named gap / disposition |
|---|---|---|---|
| `firmware` | embedded-binary | — | no_std binary: boot, worker sequencing, board halves of Hooks/Platform. The boot path's cross-boot state — the EF_HARDENED lap and scratch-word lock carry — is RSKeyBootHardening (M7), precisely because this crate has no host tests; the FIDO state it builds is reconstructed host-side in rsk-device (ctap.rs:82-93). Worker scheduling and USB bring-up remain implementation mechanics, with transport state owned by RSKeyTransport. |
| `firmware-ns` | embedded-binary | — | TrustZone Non-secure classes, packet framing and TIMER1; no worker or applet state is instantiated here. Protocol state is host-tested in rsk-usb; full ELF crypto, lifecycle, presence and hostile-access checks are tests/95 through tests/99 for the default profile. The ZMK profile links this framing runtime into Core1 Zephyr; its hardware attribution and flash-parking evidence remain pending under PLAT-TZ-010. |
| `firmware-split` | embedded-binary | — | Legacy Rust Piantor peripheral: GPIO scan and UART snapshots only, without authenticator state. Debounce, key maps and wire recovery are host-tested in rsk-keyboard; electrical validation remains a board obligation. This binary is separate from the native ZMK right-half image. |
| `rsk-bench` | out-of-scope | — | latency statistics for the on-device harness; not part of the security argument. |
| `rsk-bip39` | pure | `crates/rsk-bip39/src/kani.rs` | — |
| `rsk-crypto` | pure | `crates/rsk-crypto/src/base64url_kani.rs`<br>`fuzz/fuzz_targets/aes_gcm.rs`<br>`fuzz/fuzz_targets/chachapoly.rs` | — |
| `rsk-devconf` | state-partial | `RSKeyAdminSurface` | the enabled-set lifecycle is modelled (mask writes, the lock-code-only write, the clamp as a construction). This crate DOES touch flash — it owns EF_DEV_CONF end to end (validate, merge onto the stored record, trim to cap, put) and the DEV_CONF_DIRTY latch the composition roots drain to reload their cached mask; who may drive a write is the four callers' gate, plus the configuration lock this crate enforces for all four. The lock is not modelled: it only removes WriteConfig transitions, which leaves every invariant here standing, but it narrows what AdminSurfaceAlwaysReachable promises in English — the channel stays open, and a device locked with a code its owner does not hold is re-enabled only through a factory wipe. Its tests are the crate's own and ykman's lock-code test. The TLV codec itself — well-formedness, merge widths, the two-parsers refusal — is single-step and carried by the crate's tests; still zero Kani proofs. |
| `rsk-device` | state-partial | `RSKeySecurityState` | presence arbitration is modelled and Kani-proved; capability gating is RSKeyAdminSurface. Dispatcher selection/reset semantics are RSKeyAppletSeams; the remaining fast-path wiring is single-dispatch glue rather than a separately modelled state machine. |
| `rsk-display` | state-partial | `RSKeyTrustedDisplay` | the confirm ceremony (WhatIsConfirmedIsWhatIsShown, decomposed as SEC-DISP-001..003) is modelled; the wait owner and the fourth PIN door stay in RSKeySecurityState. The menus and settings flows are navigation over that same armed-touch chokepoint. The device-PIN SCREENS are too, but `EF_DEVICE_PIN` itself is not: it carries a second independent persistent retry ladder that `local_pin_gate` spends, and it is the PIN half of the host-side vendor gate as well — PLAT-MODEL-011 is where that scope obligation lives. |
| `rsk-ec` | pure | `crates/rsk-ec/src/tests.rs`<br>`crates/rsk-ec/src/key_tests.rs`<br>`crates/rsk-ec/src/key_x25519_tests.rs`<br>`crates/rsk-ec/src/key_bp_kat.rs`<br>`crates/rsk-ec/src/curve_tests.rs`<br>`crates/rsk-ec/src/pubdo_tests.rs` | — |
| `rsk-fido` | state-modelled | `RSKeySecurityState` | — |
| `rsk-fs` | state-partial | `RSKeyStore` | the committed store, the delete write-order and the present-cache soundness are modelled (M3 lifted powercut_model.rs to TLA+ and ties R0p to it); phase 6 composes the FIDO reset projection with delete_landed and the real byte-cuttable Fs stack. Command status, uncertain-write rescan, mutation generation and dynamic-capacity admission are outside this status-free projection and are exercised by real-NOR fault tests. Values are still two opaque tokens, so a content-corrupting defect is out of reach, and Fs::factory_wipe's two-phase sweep remains the security module's ordering (SeedLeadsTheWipe), not this one's. |
| `rsk-keyboard` | state-unmodelled | — | RSKeySecurityState: extend the local-consent abstraction to fixed PIN capture, shield exit, split resynchronization and copied-mailbox ownership. |
| `rsk-led` | pure | `crates/rsk-led/src/kani.rs` | — |
| `rsk-mgmt` | state-partial | `RSKeyAdminSurface` | what is left after the EF_DEV_CONF codec moved to rsk-devconf: the CCID command surface (INS 0x1C/0x1D, and 0x1E acknowledged with nothing done) and the strict-config presence gate on WRITE CONFIG. AdminSurfaceAlwaysReachable models this applet as the always-on carve-out, and the applet holds no flash state of its own. |
| `rsk-mldsa` | pure | `crates/rsk-mldsa/src/round_kani.rs`<br>`fuzz/fuzz_targets/mldsa_roundtrip.rs`<br>`fuzz/fuzz_targets/mldsa_verify.rs` | — |
| `rsk-oath` | state-partial | `RSKeyAppletSeams` | status lifetime and access-code removal are RSKeyAppletSeams; calculation's access-code and touch gates are RSKeyAppletPolicies. The MAC access code has no retry budget, so its byte-level mutual-auth acceptance remains differential-oracle territory rather than a fabricated lattice counter. |
| `rsk-openpgp` | state-partial | `RSKeyAppletSeams` | status lifetime is RSKeyAppletSeams; PW1/PW3/RC budgets are RSKeyRetryLattice; algorithm-attribute changes invalidating the old key pair are RSKeyAppletPolicies. MSE repointing and the per-slot UIF value space remain below the abstraction. |
| `rsk-otp` | state-partial | `RSKeyAppletSeams` | oathOtpPin status is in RSKeyAppletSeams; protected-slot configure/update/delete/swap and the combined use/session anti-replay step are RSKeyAppletPolicies. The six-byte slot code has no retry counter; four physical slots collapse to one symmetric lifecycle in the model. |
| `rsk-phy` | pure | `crates/rsk-phy/src/kani.rs`<br>`fuzz/fuzz_targets/phy_tlv.rs` | — |
| `rsk-piv` | state-partial | `RSKeyAppletSeams` | status lifetime is RSKeyAppletSeams; PIN/PUK budgets are RSKeyRetryLattice; NEVER/ONCE/ALWAYS slot policy and freshness spending are RSKeyAppletPolicies. Key material and touch I/O stay below these state abstractions. |
| `rsk-rescue` | state-partial | `RSKeyAdminSurface` | the operator-presence gate on every privileged command is modelled (PrivilegedOpNeedsPresence); the commands' own payloads — the phy identity record (its codec is rsk-phy now), KEYDEV signing, the fuse/rollback state machines — are single-step data handling carried by the crate's four test files, not a state machine. |
| `rsk-rsa` | pure | `crates/rsk-rsa/src/kani.rs` | — |
| `rsk-sdk` | state-partial | `RSKeyAppletSeams` | Dispatcher::current is the seam module's sel. APDU command chaining remains outside RSKeyTransport, which covers CTAPHID framing rather than the SDK's per-applet chain buffer. |
| `rsk-secret` | pure | `crates/rsk-secret/src/tests.rs` | — |
| `rsk-sha256` | pure | `crates/rsk-sha256/src/tests.rs`<br>`fuzz/fuzz_targets/sha256_diff.rs` | — |
| `rsk-sha512` | pure | `fuzz/fuzz_targets/sha512_diff.rs` | — |
| `rsk-slip39` | pure | `crates/rsk-slip39/src/kani.rs`<br>`crates/rsk-slip39/src/tests.rs` | — |
| `rsk-store` | state-partial | `RSKeyStore` | the Storage contract it implements — atomic append, an enumeration-completeness flag — is taken as RSKeyStore's backend assumption; the two-partition counter/main ring, is_counter_fid routing, wear and page reclaim, and compact are backend mechanics the model abstracts. Storage v2 authentication, complete-set authority, root migration and attended legacy import are outside this model; authenticated_store and native fault tests exercise those concrete mechanisms. Program/erase readback, a committed mutation followed by an error, and multi-fault recovery are held by real-backend controls rather than that model's pre-commit-refusal arm. |
| `rsk-ui` | state-partial | `RSKeyTrustedDisplay` | hit_confirm's disjoint Allow/Deny zones are the modelled seam (OnlyAllowConfirms's Rust owner); rendering, fonts and the settings codec are pure functions under their own 14 Kani proofs and render tests — no screen-transition state lives in this crate (the ceremony state machine is rsk-display's). |
| `rsk-usb` | state-partial | `RSKeyTransport` | the CTAPHID reassembler's channel/sequence/length state machine is modelled (M8), and SEC-TRANS-001..003 are tagged on feed and on the dispatcher that consumes its Outcome. The async transport loop's bounded-write liveness (the 0x075D wedge fix) is NOT proved: two host regressions cover write_frames, the response path, and no mutation record stands behind them. CCID framing and the secure_pin codec are single-step, Kani-proved and unit-tested; keyboard framing is unit-tested only — kbd.rs has no Kani harness. |
| `rsk-vendor` | state-partial | `RSKeySecurityState` | ConfigOp/plat in the security model; the config-write pipeline it shares with rsk-devconf (persist_dev_conf) is RSKeyAdminSurface now. Still open: UNLOCK is modelled wider than its real gate (the one-shot MSE channel + lock_engaged). |
| `rsk-wipe` | out-of-scope | — | flash-erase utility, runs once in a maintainer's hands; not part of the runtime security argument. |
| `rsk-x509` | pure | `crates/rsk-x509/src/tests.rs` | — |
<!-- assurance-table:end -->

`python scripts/assurance_gate.py --write-readme` regenerates the table. The
ordinary gate refuses a stale block, so this published view and the tree cannot
drift independently. A non-zero cell means that evidence names the property;
it does not promote MODELLED-ONLY to a proof or turn bounded Kani into PROVEN.

## Abstractions — where the model deliberately departs from the firmware

**This section used to open by claiming every abstraction here admits *more*
behaviour than the firmware, "which is sound for safety". That was false**, and
the one that broke it was holding the green run up: `PowerCut` left the seed as
the cut found it, while the firmware regenerates a missing seed on **every**
boot that can read its fused key (`firmware/src/main.rs:808`,
`tools/emu/src/device.rs:520`). A cut device
was permanently seedless in the model and could never hold a usable credential
again — the model was *narrower* than the code, which is the one direction a
safety argument cannot absorb. It is fixed (`BootEnsuresSeed`), and every
departure is now listed **with its direction**.

Read a counterexample back against the code before believing it either way: two
of the three modelling artifacts caught while building this were wider-than-code
abstractions producing traces the firmware cannot follow.

### Wider than the firmware — sound for safety, noisy for counterexamples

- **Time is nondeterminism.** Token expiry (`PUAT_INITIAL_USAGE_LIMIT_MS` /
  `PUAT_MAX_USAGE_PERIOD_MS`), the stateful-walk idle window and the presence
  timeout are actions enabled at any moment rather than clocks. Only the reset
  window uses the coarse `clock`, because its *boundary* is the property.
- **`WarmReset` is enabled mid-sequence**, which the synchronous worker would
  not permit; `PowerCut` reaches the same flash states and is the realistic
  interrupter.
- **`BackupFinalize` is ungated.** The real `BACKUP_FINALIZE` carries the PIN
  half of the gate and a deliberate hold (`vendor.rs:983-995`). Widening where
  the marker can be **set** never widens where it can be **lost**, and the loss
  is what the invariant is about.
- **Any boot may mint the grant record, or not.** `BootEnsuresSeed` leaves
  `gate.ppuatRec` either way. `ensure_seed` skips the mint on a vendor-soft-locked
  key (`seed.rs:673`), and mints nothing when a step before it fails or the record
  cannot be read or opened — an error `firmware/src/main.rs:808` drops. The trace
  mapper pins the mint it predicts for the unlocked emulator, so R4a still holds
  the recording to one branch.
- **A regenerated seed still opens the credentials made under the old one.**
  `store.seed` is one boolean, so the model cannot tell the owner's seed from
  the one a boot minted after a torn wipe; in the firmware those credentials are
  cryptographically dead. The reset snapshot's `snap.seed` *does* make that
  distinction, but only for the backup-marker clause.
- **The order within a sweep phase is arbitrary.** `for_each_key` yields in
  flash-ring order (`fs.rs:442-445`), which is *a* fixed order per device state,
  not a free choice. Both findings below need only that some reachable ring
  order puts one delete before another.
- **`DeviceUnlock` is ungated and needs no device lock.** The real vendor
  `UNLOCK` (`vendor.rs:590-619`) requires the seed to be stored *wrapped* — only
  a soft-locked device has an `EF_KEY_DEV_ENC` to open — and the host to present
  the 32-byte lock key. The model requires only a live flash seed. It also omits
  `AUT_DISABLE` (`config.rs:434-435`), which only ever *clears* the RAM copy.
  Both widen where `ram` can be TRUE, never where it must be FALSE, and it is
  the RAM copy **surviving** that the invariant is about.
- **`ResetAborts` fires at any of the wipe's three positions** and models every
  `?` in `reset.rs:71-72, 116-128` as one transition — a `force_delete` error, a truncated
  `for_each_key` (`reset.rs:159-163`), the `RESET_MAX_DELETES` backstop, a failed
  `ensure_seed`. Which of them a real device can be made to hit, and by whom, is
  not modelled: the abort is available unconditionally, which is the sound
  direction and is why the counterexample it produces is about the *strength of
  the ordering*, not a reachable attack.

### Narrower than the firmware — the risk direction, and the whole list

Anything here can hide a real defect, so each one is a standing question rather
than a settled abstraction.

<!-- narrow-roster:start -->
<!-- Generated by scripts/narrow_gate.py --write; do not edit. -->
- **One credential per relying party**, `MAX_RESIDENT_CREDENTIALS` = 2 rather
  than 256, two RPs, two channels. The retry pair is narrower in some runs and
  not others, and the difference is the configuration: `MaxRetries` :
  `MismatchLimit` is the shipped 8 : 3 in `Shipped.cfg` and the mutant family
  generated from it, so "a defect that needs the sixth retry" is in reach
  THERE and finds nothing — while `AlwaysUv`, `PermWide`, `ForceChange`,
  `Fairness` and `Liveness` run 2 : 1 and `TokenRefinement` runs 1 : 1, which
  is the same relation one size down and not the shipped pair. What
  remains narrow is the cardinality: a defect needing a third credential or a
  third channel is still out of reach, and `formal/scopes.txt` records what the
  roster actually needs — two channels (`BugCmWalkIgnoresChannel` is GREEN at
  one), and, measured rather than assumed, **one** relying party, which every
  mutant here fires at. Nothing in the roster probes above two anywhere. That is
  a measurement of the roster, not a proof about defects it does not contain.
  **Disposition: bounded-elsewhere** — `formal/scopes.txt`
  `RSKeySecurityState/Channels` (minimum 2, measured on
  `NoAuthorizationBypass`); `formal/scopes.txt` `RSKeySecurityState/RPs`
  (minimum 1, measured on `NoUnmanageableCredential`). The cardinality is
  bounded where it was measured: `RSKeySecurityState/Channels` records the two
  channels `BugCmWalkIgnoresChannel` needs, and `RSKeySecurityState/RPs` the
  single relying party every mutant of this roster fires at, so narrowing either
  below its recorded minimum is a red row rather than a quieter run.
- **Permission sets are the five a host actually requests**, not all 16 subsets
  (`PermSets`); `largeBlobWrite` is modelled as the empty set that
  `consume_after_user_presence` leaves behind. A defect reachable only from an
  unusual permission combination is not modelled.
  **Disposition: bounded-elsewhere** — `assurance/assumptions.toml` `WidePerms`.
  The five subsets are the narrow arm of a standing assumption rather than a
  claim about the code: `WidePerms` runs the other arm over all sixteen, so the
  eleven a host can also obtain are covered by a configuration that can fail.
- **The wait's scope is modelled as the owner of an open touch wait**, while
  the worker sets it around the whole dispatch (`Arbiter::set_wait_scope`).
  Scope entry clears a previous dispatch's cancellation; the wait preserves
  cancellation received during the current dispatch. Wait exit clears the
  cancellation before another ceremony. The Kani harness covers entry, and
  `w8_a_cancel_that_raced_in_does_not_leak_into_the_next_wait` covers exit.
  **Disposition: bounded-elsewhere** — `crates/rsk-device/src/presence_tests.rs`
  `w8_a_cancel_that_raced_in_does_not_leak_into_the_next_wait`. The model and
  the Kani harness share the blind spot, and the unit test
  `w8_a_cancel_that_raced_in_does_not_leak_into_the_next_wait` is the
  complementary source obligation that pins the drop at the exit of a wait;
  registering it is what stops that test being deleted with every model row
  still green.
- **The button build only** (`presence.shows_confirm() = FALSE`), so the reset
  window always applies; a display build bypasses it by design (`reset.rs:37`)
  and that path is unmodelled.
  **Disposition: open-obligation** — `assurance/configurations.toml` — the
  `firmware-display` settling question. The display build's presence path is not
  modelled here at all, and the obligation is open where it belongs: the
  `firmware-display` column of the build-configuration matrix carries the
  settling question a panel that bypasses the reset window has to be answered
  in.
- **A registration with a PIN set and no token — CLOSED, and what is left of it
  is one conjunct.** CTAP 2.1 §6.1.2 steps 7/10 serve a NON-discoverable
  credential on presence alone even where a PIN is set
  (`makecredential.rs:635-637`), and `Next` carries it now:
  `RegisterNdStart` / `RegisterNdTouched` / `RegisterNdRefused`, guarded by
  `McTokenlessGuard(FALSE)`. It writes nothing, because
  `makecredential.rs:918-919` stores only under `req.rk`, so it carries no `rp`
  either. What stays narrow is the `~tok.live` conjunct in that guard: above
  `state.rs:648` the same touch SPENDS a live token without binding it, and tier
  A has no word for that edge — its `UseMc` admits an authorized event only
  under `~pinSet \/ (live /\ permissionMc)` and its `Consumed` requires the rpId
  binding this path never makes. So the model takes the states where B and the
  firmware agree exactly (`consume_after_user_presence` is a no-op there) and
  leaves widening tier A to the stage-4 token-refinement work. Falsifiable at
  both halves: `Solo_BugUvNotRqdIgnoresRk.cfg` (a discoverable credential served
  token-lessly with a PIN set) and `Solo_BugTokenlessIgnoresAlwaysUv.cfg`
  (§6.1.2 steps 6.2/6.4 dropped), each RED on `NoAuthorizationBypass`, each with
  a code co-mutant in the same function.
  **Disposition: closed** — `formal/Solo_BugUvNotRqdIgnoresRk.cfg` (required
  RED); `formal/Solo_BugTokenlessIgnoresAlwaysUv.cfg` (required RED). Both
  halves are falsifiable in the tree: `Solo_BugUvNotRqdIgnoresRk.cfg` and
  `Solo_BugTokenlessIgnoresAlwaysUv.cfg` are required RED, so the closure rests
  on two configurations that must fall rather than on the paragraph that says it
  closed.
- **`largeBlobs`, `getNextAssertion`, the MSE seed-backup channel and built-in
  UV are absent.** They carry their own channel-ownership rules
  (`state.rs:33-54`, `:384-390`) that this model does not check — the most
  obvious place to extend it. The trusted-display ceremony is NOT on that list
  and used to be: `RSKeyTrustedDisplay` models the panel's Approve/Deny with
  its own configurations in the safety tier. What stays absent is its meeting
  with the rules above — no configuration here runs a panel ceremony and a
  CTAPHID channel together.
  **Disposition: open-obligation** — `assurance/configurations.toml` — the
  `largeblob-ext` settling question; `assurance/platform.toml` `PLAT-MODEL-011`
  (pending). The absent flows are owed elsewhere and still owed: `largeblob-ext`
  is a build column whose settling question is open, and `PLAT-MODEL-011`
  carries the vendor seed-export surface `EF_DEVICE_PIN` gates — neither is
  closed, and this row says which of the two kinds of not-closed each one is.
- **Two transports** (CTAPHID, CCID). `SCOPE_OTP` and the on-panel
  `SCOPE_NONE` ceremonies are not modelled.
  **Disposition: accepted** — `assurance/threat_clauses.toml`
  `TM-HOST-TWO-TRANSPORTS`. Two transports is the threat model's own scope:
  `TM-HOST-TWO-TRANSPORTS` is the clause the CTAPHID and CCID pair is stated in,
  and the OTP and on-panel ceremonies are outside what any property here is
  claimed about.
- **OATH's access-code REMOVAL is modelled now — CLOSED, and the closure proves
  the diagnosis.** The hole stood recorded for two revisions: an ungated removal
  is *definitionally* invisible to `NoStatusOutsideItsSelection`, whose
  `oathCode` exemption fires exactly when `~oathCodeSet` — the very state the
  removal produces. The repair is therefore a recorder at the STEP, not a change
  to the exemption: `OathRemoveCode` carries the gate
  (`crates/rsk-oath/src/lib.rs:370-372`) as a Guard/Policy pair and
  `AccessCodeRemovalNeedsTheCode` is its own invariant. Measured exactly as the
  diagnosis predicted: the action adds no new kind of state, while
  `BugRemoveCodeUnvalidated` falls RED in 71 — a violation no state
  predicate could ever have seen, caught by the step recorder.
  **Disposition: closed** — `formal/SeamSolo_BugRemoveCodeUnvalidated.cfg`
  (required RED). The step recorder is what closed it, and
  `SeamSolo_BugRemoveCodeUnvalidated.cfg` is required RED — so an ungated
  removal no state predicate could ever have seen now has a configuration that
  falls over it.
- **The two assignment-shaped holes are closed.** `NoKeyOpOnTheAdminStatus`
  now asserts `fresh = pfresh` and, while OpenPGP is selected under one-shot
  PW1, `held["pw1"] = psig`. `BugPinFreshOutlivesPin`,
  `BugPinFreshNotSpent` and `BugSigPinNotSpent` therefore fall structurally in
  42, 45 and 212 distinct states; they no longer depend on their own `viol`
  assignment to report the defect.
  **Disposition: closed** — `formal/SeamSolo_BugPinFreshOutlivesPin.cfg`
  (required RED); `formal/SeamSolo_BugPinFreshNotSpent.cfg` (required RED);
  `formal/SeamSolo_BugSigPinNotSpent.cfg` (required RED). All three are
  structural now: `SeamSolo_BugPinFreshOutlivesPin.cfg`,
  `SeamSolo_BugPinFreshNotSpent.cfg` and `SeamSolo_BugSigPinNotSpent.cfg` are
  required RED without their own `viol` assignment, which is the difference
  between a defect the invariant sees and one the mutant announces.
- **Three of `is_fido_gate_fid`'s FIVE records are modelled** — `EF_PIN`,
  `EF_ALWAYS_UV` and `EF_BACKUP_SEALED`. `EF_DEVICE_PIN` and `EF_MINPINLEN` are
  absent. It was six until `eab4b5c` moved `EF_PAUTHTOKEN` out: the predicate's
  own rule is "records whose *absence* is permissive", a grant is a permission,
  so its absence is restrictive, and it was the one member that never met the
  rule. It is a secret here now, swept in phase 1.
  **Disposition: open-obligation** — `assurance/platform.toml` `PLAT-MODEL-009`
  (pending); `assurance/platform.toml` `PLAT-MODEL-011` (pending). The two
  absent records are registered questions rather than an omission:
  `PLAT-MODEL-009` is `EF_MINPINLEN`'s floor and disclosure list and
  `PLAT-MODEL-011` is `EF_DEVICE_PIN`'s gated surface, both still pending in the
  platform ledger.
- **The flash layer holds two records** (`Fids`), and stands for `Fs` over a
  `Storage` backend with none of the applets, the seal, `rsk-store`'s
  two-partition ring, wear or reclaim in it — and no value bytes beyond "which
  of two distinct values". A defect needing a third record, a second partition
  or a particular byte pattern is out of reach.
  **Disposition: bounded-elsewhere** — `formal/scopes.txt` `RSKeyStore/Fids`
  (minimum 2, measured on `NoRecordLostToMetaWrite`). RSKeyStore/Fids is where
  the flash layer's two records are recorded, and the minimum is the one
  BugMetaAddDropsOnFault needs: one fid to write, one whose record must survive
  the write.
- **Two CTAPHID channels at the reassembler.** One owns the transaction and
  one splices into it, which is exactly what a cross-channel splice needs and
  no more. A defect that needs a third channel — an interleaving of two
  intruders, or a channel table that fills — is not reachable at this scope.
  **Disposition: bounded-elsewhere** — `formal/scopes.txt`
  `RSKeyTransport/Channels` (minimum 2, measured on `NoCrossChannelSplice`).
  RSKeyTransport/Channels records the two the reassembler needs — one to own the
  transaction and one to splice into it — which is the minimum
  BugContIgnoresChannel falls at.
- **A frame carries a CHUNK, not payload bytes, and the buffer holds three
  of them** where CTAPHID's real message is a hundred and twenty-nine frames.
  The properties look only at which channel a chunk came from, whether it
  arrived in order and how many the buffer holds, so a defect in byte handling
  — an offset, a length field, a partial copy — is invisible here by
  construction.
  **Disposition: bounded-elsewhere** — `formal/scopes.txt` `RSKeyTransport/Cap`
  (minimum 2, measured on `NoBufferOverrun`). RSKeyTransport/Cap is the buffer's
  whole capacity here, and the module's own precondition is two; a frame carries
  a chunk rather than payload bytes because none of the three properties looks
  at byte contents.
- **The OTP use counter runs to a handful of steps** (`CounterMax`) where the
  record's is `0x7FFF`, and the session to a single wrap (`SessionMax`) where
  the record's is a byte. Two of the three things this bullet used to say had
  no state to appear in now do — a session beside the counter, and a second
  slot (`Slots`) to move a record to — and a mutant falls on each. The third
  does not: `OtpUse` types and steps in one action, so a press whose advance
  the store REFUSES has no failing arm here. A warm reboot needs none: it is
  `OtpPowerCycle`, as a cold one is, since both restart the session and owe each
  record the step its first press takes. Nor does the top of the range: a
  defect needing the real ceiling, or more sessions than one wrap, still has
  nowhere here to appear.
  **Disposition: bounded-elsewhere** — `formal/scopes.txt`
  `RSKeyAppletPolicies/CounterMax` (minimum 2, measured on
  `OtpCounterNeverRepeats`); `formal/scopes.txt`
  `RSKeyAppletPolicies/SessionMax` (minimum 1, measured on
  `OtpCounterNeverRepeats`); `formal/scopes.txt` `RSKeyAppletPolicies/Slots`
  (minimum 2, measured on `OtpCounterNeverRepeats`);
  `crates/rsk-otp/src/counter_kani.rs`
  `use_counter_climbs_and_stops_at_the_ceiling`. The three scopes are the replay
  position's own domain, one row each: RSKeyAppletPolicies/CounterMax is the
  persisted half's range, RSKeyAppletPolicies/SessionMax is the volatile half's,
  and RSKeyAppletPolicies/Slots is the set a record can be moved between. Every
  mutant of the roster fires at the recorded minimum of each, so the arithmetic
  is checked at a domain the firmware's own is far wider than. What no scope of
  this model reaches is bounded at source instead:
  use_counter_climbs_and_stops_at_the_ceiling quantifies over every session byte
  and both stepped writers across the whole 0x7FFF domain. Only SlotRecord's
  methods write the counter, since its tail is private: a CONFIGURE zeroes it, a
  boot's first press steps it through one of those two rules, and a press
  through the other, after promoting an unused counter to 1. A raw write to a
  slot FID is below the type, and outside this bound.
- **The PIN comparison is a nondeterministic boolean** (`correct`), and the
  counters and their stored maxima run to two (`Max`) where the card's are a
  byte. Administrative doors include OpenPGP F2, RESET RETRY P1=02, D3, KDF
  reseeding and PIV FA. Status lifetime is coarse; PW1's other mode may stay
  held after a wrong attempt, and resetting-code presence is tracked separately.
  KDF key presence is an input rather than a model of key lifetime. Commands are
  completed and fault-free: a torn F2 increase can leave its new count above the
  old stored maximum, so CountWithinMaximum is not an all-path firmware claim.
  Cryptography, PIN bytes, wire framing and interrupted record writes remain
  outside the abstraction.
  **Disposition: bounded-elsewhere** — `formal/scopes.txt`
  `RSKeyRetryLattice/Max` (minimum 2, measured on `CountWithinMaximum`).
  RSKeyRetryLattice/Max is the ceiling every counter and every stored maximum of
  that module runs under, and the one every mutant of it fires at; the secret is
  abstracted to matched or not-matched, so the model is the arithmetic around a
  comparison's answer.
- **The capability mask is a set of opaque capabilities**, not the 16-bit
  `USB_ENABLED` bitmask, and the clamp to the supported set is enforced by
  construction rather than checked. The config-lock TLV is present only as the
  class of write that carries no capability change, and its
  unsealed-disclosure hole is a data-handling property that stays in the strip
  function's unit tests.
  **Disposition: bounded-elsewhere** — `formal/scopes.txt`
  `RSKeyAdminSurface/Caps` (minimum 1, measured on
  `DisabledAppletNeverDispatches`). RSKeyAdminSurface/Caps is one opaque
  capability, which is what every mutant of the admin surface fires at, and the
  clamp to the supported set is modelled by construction rather than checked.
- **The boot scrub counts superseded weak-sealed copies without naming which
  record each one shadows** (`MaxWeak`), and the device is assumed
  OTP-provisioned — a pre-OTP board never laps and has nothing to scrub. A
  defect that depends on WHICH record a stale copy belongs to is not
  expressible.
  **Disposition: bounded-elsewhere** — `formal/scopes.txt`
  `RSKeyBootHardening/MaxWeak` (minimum 1, measured on `MarkerNeverLies`).
  RSKeyBootHardening/MaxWeak is one superseded copy, the scope every mutant of
  the boot module fires at, and the count does not name which record each
  shadows.
- **The reset window is modelled at its narrowest** (`ResetWindow` at its
  floor): the model asks whether a reset is refused outside the window at all,
  not how long the window is. The firmware's is a ten-second timer, so a
  defect in the timing itself — a clock that does not advance, a window that
  reopens — is a question about a duration this scope does not carry.
  **Disposition: bounded-elsewhere** — `formal/scopes.txt`
  `RSKeySecurityState/ResetWindow` (minimum 0, measured on
  `NoAuthorizationBypass`). RSKeySecurityState/ResetWindow is recorded at its
  floor and measured against NoAuthorizationBypass, so the window is modelled at
  its narrowest rather than at the duration the firmware waits.
- **No modelled action can fail a flash write.** The only tears are a power
  cut and an aborted reset BETWEEN two writes that succeeded, so a store that
  answers `Err` — and a best-effort rollback that fails in its turn — is
  outside every configuration the FIDO properties are checked on.
  **Disposition: open-obligation** — `assurance/platform.toml` `PLAT-CRED-002`
  (pending). PLAT-CRED-002 is the registered form of this and is still pending:
  no action of the module can fail a flash write, so an Err from a put, and a
  best-effort rollback that itself fails, are outside every configuration.
- **`reset()` is the only modelled deleter of the PIN record, and it is not
  the only one.** `Fs::factory_wipe` bypasses it entirely, so every invariant
  that reads "the PIN record is gone" is about one of the two ways it can go.
  **Disposition: open-obligation** — `assurance/platform.toml` `PLAT-TOKEN-004`
  (pending). PLAT-TOKEN-004 is the registered form and is still pending: the
  modelled reset is not the only deleter of the PIN record, and no configuration
  in this tree runs the path that bypasses it.
<!-- narrow-roster:end -->

### Liveness — three properties, and what is deliberately NOT asserted

`Spec` is still safety-only; `FairSpec` adds weak fairness on three things and
`Liveness.cfg` checks `EveryOpQuiesces`, `EveryWaitReleases` and
`EveryWalkCloses` against it. The fairness is the load-bearing part, because an
assumption the implementation does not honour makes its property meaningless:
the synchronous worker (`worker.rs:469-495`) never parks a sequence, the
presence wait times out on its own budget (`crates/rsk-device/src/presence.rs:220-221`), and
`expire_stale_sequences` (`state.rs:730-736`) retires an idle cursor. Nothing
else is fair — not a press, a release, a host cancel, a power cut, a warm reset
or any `*Start` — because assuming a user eventually touches or a device is
eventually replugged would prove liveness the device does not have.

That is why **`lock.soft ~> ~lock.soft` is not asserted.** The soft lock clears
only on a correct PIN or a real power cycle, and neither is the device's to
promise; asserting it would need `WF(PowerCut)`, which is a claim about the user.

### The fairness audit, and the one conjunct that needed checking

`WF_vars(A \/ B)` promises only that **some** disjunct fires, and that is what
E160 was: `LocalCeremonyEnds` folded into `OpAdvances`, so the PIN ladder
discharged the obligation while a panel wait that had taken its confirm sat open
for ever. The repair pulled it out; the reason it mattered stayed a paragraph.
All four conjuncts read against the code:

| Conjunct | Shape | What owes it in the firmware | Verdict |
|---|---|---|---|
| `WF_vars(OpAdvances)` | **18 actions** | the synchronous worker: one `Exchange` at a time, under a lock, dispatch runs to completion (`worker.rs:469-495`) | sound **because** every disjunct is gated on `op.kind` while `Idle` gates every `*Start` — now asserted, not argued |
| `WF_vars(TouchTimeout)` | one action | the wait's own timeout (`crates/rsk-device/src/presence.rs:220-221`) | sound |
| `WF_vars(WalkExpires)` | one action | `expire_stale_sequences` (`state.rs:730-736`) | sound |
| `WF_vars(LocalCeremonyEnds)` | one action | the ceremony's own dispatch puts `WAIT_SCOPE` back (`worker.rs:613-615`) | sound — the E160 repair |

`OpAdvancesIsOneActivity == ENABLED OpAdvances => ~Idle` is the first row's
argument as an invariant: if no disjunct can be enabled while the device is
quiescent, then every disjunct that *is* enabled belongs to the single in-flight
`op`, and the promise means what its comment says. GREEN over 14 514 424 distinct
states at the liveness constants; when it went in (`c749779`) that cost about 5%
more wall clock than the plain safety run — twenty `ENABLED` evaluations per state
are cheap.
`BugFairnessFoldsLocalCeremony` is E160 verbatim and falls in **40 distinct
states at depth 4**, where the liveness layer needed 423 900 states and a
temporal check to see the same defect.

One thing the audit turned up that is a statement rather than a repair:
`OpAdvances` includes `ResetAborts`, which the firmware promises nothing about.
It is harmless because it is never the *only* enabled disjunct — `ResetSweepSecrets`
and `ResetSweepGates` are enabled at every step where the abort is, both having
an `ELSE` branch that advances — so `WF` over the disjunction never rests on it.

### The liveness layer had outgrown its heap, and `floors.txt` is the one line

`Liveness.cfg` runs at **smaller constants than the safety matrix** — one relying
party, one channel, `MaxRetries` 2 : `MismatchLimit` 1 — and the reduction is a
parameter of the same generator function, not a hand-edited file. Two rounds ago
that config was 805 268 distinct states in 118 s, against `Liveness_Full.cfg`'s
6 664 764 in 1475 s: a measured 15.7× for the same verdict, which is why the
routine configuration is the small one.

It grew to **7 903 336 distinct states**, and the state graph stopped being the
cost. TLC builds a behaviour graph on top of it — **23 710 008 nodes** — and at
`run-tlc.sh`'s default 4 GB heap the final temporal check **runs out of memory**
after 1500 s, with the state search already complete. So the reduced constants
are no longer reduced enough — but the ceiling is the JVM's rather than TLC's,
and **`HEAP=12g ./run-tlc.sh Liveness.cfg` is GREEN** over the same 7 903 336
distinct states at depth 43, in **1555 s**. So the three properties do hold at
these constants; what changed is that the routine command no longer established
it.

**`floors.txt` carries that heap per config now**, so the routine command
establishes the verdict again.

<!-- run-count-liveness-row:start -->
<!-- Generated by scripts/run_count_gate.py --write; do not edit. -->
`./run-tlc.sh all` runs `Liveness.cfg` at the heap `floors.txt` gives it, and
it is **GREEN over 14 514 424 distinct states in 3172 s**, in the same matrix
run as everything else in the Results table.
<!-- run-count-liveness-row:end -->

This section quotes two older readings of the same configuration, 7 903 336 and
then 7 602 760 — an exhaustive count is reproducible, so those 300 576 states are
the model's to explain and not the run's, and nothing on this page says which
change spent them. The jump from there to the count above is explained: it is the
token-less non-discoverable registration entering `Next`. **The heap headroom
went with it.** The behaviour graph was 23 710 008 nodes when 12 GB was chosen
against a 4 GB failure; the state graph is 41% bigger now and 12 GB still holds,
but the margin that number was picked with is no longer the margin it has.

`Liveness_Full.cfg`, the same properties over the safety matrix's 48.7 M states,
is still not attempted: the reduced config already needs 12 GB and 22 minutes,
and `list_liveness` leaves it off the tier for that reason. Its floor row carries
a 24 GB heap **no run has asked for** — the one measurement on this page that
belongs to no machine yet.

The three `LiveMut_*` configs are unaffected either way and all three still fall
on the property that names them in 4 s each — a counterexample search halts long
before the graph is built.

There is still no `SYMMETRY` on `RPs`/`Channels`, which costs time and not
soundness.

## Phase 5: bounded token refinement pilot

`RSKeyTokenAbstract.tla` is tier A; `RSKeySecurityState.tla` is B; production C
is `(FidoState, TokenPersistentView)`. TLC's native `INSTANCE` checks R1s in
`TokenRefinement.cfg`; `TokenRefinementOutcome.cfg` checks R1o separately so a
successful state stutter cannot hide behind `[Next]_vars`. The dead-token
outcome mutant is RED while the corresponding state projection still stutters.

`AllowedEventRel` is A's only relation. `Next` existentially closes it, and
`RSKeyTokenExport.tla` serializes the complete TLA-owned domains and allowed
relation. The host exporter contains no operation list or transition guard.
Codegen currently reports 44 states, 12 operations, 3 outcomes, 69,696 checked
tuples, and 1,039 allowed edges; the generated Rust self-test exhausts that full
product rather than sampling non-edges.

The lower bridge is bounded: Kani owns R0a/R0p, R2a/R2b, and R3a/R3b harnesses.
`wf_concrete` is an implication premise tested without `kani::assume`, and R2b
establishes that named steps preserve it. The complete InitC, older-firmware
persistent boundary, reset-class evidence table, `EF_ALWAYS_UV` decision, and
the strict scope of the claim are in `docs/token-refinement.md`.

Trace schema 4 added `outcome_raw` from the response byte, the power-cycle
boundary, and the two request fields §6.1.2's token-less gate is a function of;
schema 5 adds the pad, which is the third; schema 6 adds the clientPIN
**subcommand**, and with it the one boundary B used to have no opinion at — see
below.
**The `NO-OPINION` arm was not empty either, and schema 6 is what emptied it.**
A clientPIN that RE-ISSUES a pinUvAuthToken with the permissions it already holds
moves no raw field — every one it would move is already at that value — so it
arrived as a bare stutter, indistinguishable from the `getKeyAgreement` that
shares that footprint and is legitimately state-free. The subcommand separates
them (`clientpin.rs:145`'s dispatch: 0x05 and 0x09 share `get_pin_token`, 0x06 is
the built-in-UV door), read by the command's own parser through
`clientpin::assurance::trace_subcommand`. The recording carries exactly one such
boundary — `16_always_uv_gate`'s second `acfg` token, over a live token already
holding `{acfg}` — and B now answers `Authorized` there instead of shrugging.
**Measured both ways, because nothing else would have noticed:** outcome
boundaries were 13 with the rule and 12 with `TOKEN_SUBCOMMANDS` emptied. They are
**15** now, and the claim that `@TraceSecurityOutcomesMin` is what makes a retreat
to `NO-OPINION` cost something is **refuted**: drop `WrongPin` and `ResetFinish`
from `OUTCOME_BY_ACTION` and the count lands on exactly 13, the floor, still green.
What costs something is `audit_no_opinion` — a shrug on a non-gate boundary dies
unless one of four registered classes excuses it by the event's own fields. The narrow arm is checked too — an issuance door that ends with
no live token, or with permissions `PermSets` has no member for, goes back to the
stutter rather than to a guess.

R4b-event uses consensus over all inferred B interpretations; it never picks a
convenient witness. It used to answer `AMBIGUOUS` at two boundaries — both a
`makeCredential` for a **non-discoverable** credential, which writes nothing, so
a success and a refusal have identical raw footprints. The note here said
reaching 0 needed a projection field B can also predict rather than a cleverer
inference, and that was right: `rk` is an INPUT, B answers the gate from it and
from its own state, and `R4cGateAnswers` holds the recording to that answer. The
ratchet is `@TraceSecurityAmbiguousMax 0` now. The fifth falsification feeds one
Authorized and one Rejected interpretation for the same boundary and requires
`AMBIGUOUS`, so the shrug is still proven reachable where it belongs.

## Phase 6: cross-reset refinement over `rsk-fs`

`ResetNeverWeakensSurvivingState` now has a concrete phase projection in
`crates/rsk-fido/src/reset_assurance.rs`. It observes the two old-seed records,
one representative credential, PIN, alwaysUv, the backup seal, the RAM seed
copy and token liveness. Deletes are classified by the same
`reset_phase(fid)` function that delegates to production's seed/FIDO/gate
predicates; the proof has no second gate list to drift.

Four Kani harnesses establish initialization and one-step induction across
begin, each relevant delete, guarded phase advances, abort, finish, real reboot
and an unrelated FID. Each clause has its own satisfiable cover and a unit-test
mutant that makes only that clause red. The secret sweep is entered whatever the
seed loop answered, and its predicate covers the seed fids, so a seed the medium
kept holds the GATE boundary shut rather than the secret one; the projection used
to close the earlier boundary instead, which made the gate phase over a live seed
unreachable and every obligation about it vacuous — measured, merging the two
sweeps left all four harnesses green, and does not now. The persistent atomicity assumption is
the existing `rsk-fs::powercut::delete_landed` rule and its Kani proof. The
`power_cut` fuzzer supplies the missing byte-level composition by running the
complete real reset over `SeqStorage`, dropping power inside writes/erases,
rebuilding fresh caches, running boot `ensure_seed`, and mounting again.

The Verus/Creusot decision is **not now**, based on a measured Kani limit. A
direct proof through full `FidoState::reset()` was stopped after 72.45 s while
CBMC expanded at least 398 unrelated `zeroize` iterations. The security-visible
volatile projection solved the parent in 0.52 s and each clause in 0.45–0.48 s
on Kani 0.67.0, all covers reached. That is an abstraction boundary Kani handles,
not an unbounded-state obligation a third verifier would remove.

The exact C→B map, limits, run commands and destructive real-power procedure
are in `docs/reset-refinement.md`. `tests/29_reset_power_cut.py` is intentionally
unsupported by the emulator and requires a maintainer-operated throwaway board;
its existence is not a recorded hardware PASS.


## What MODELLED-ONLY does not mean

The status ladder has three rungs and only one of them looks at code:
`BOUNDED` is set by a Kani harness carrying the property's name. So a property
whose concrete face is covered by an exhaustive unit suite reads identically to
one covered by nothing — and the summary line's modelled-only count invites
exactly the wrong conclusion.

Measured, going the other way: **most of those rows have a model mutant whose
CODE twin was patched into the real tree and caught by the real suite** — how
many is generated into [`docs/assurance-vector.md`](../docs/assurance-vector.md),
because the two numbers this paragraph used to carry had both gone stale. The whole
retry lattice is one example — `NoAuthWhenBlocked`, `WrongAttemptIsCharged` and
`BudgetRisesOnlyWithItsSecret` each carry a driven, killed co-mutant, and driving
five further mutations of `check_ref`'s counter arithmetic by hand killed five of
five, one of them by a test module (`dying_tests`) written for precisely the
glitch the read-back guards. That is not a gap waiting for a bridge; it is
evidence the ladder had no column for.

It has one now. `Co-refuted` is derived by `scripts/assurance_gate.py` from
`formal/comutants.toml`, reusing `comutate.py`'s own invariant lookup rather than
a second copy of it, and counts only entries that patch real code *and* expect the
suite to catch them. Whether a driven code mutant deserves its own rung between
MODELLED-ONLY and BOUNDED is a policy question for the maintainer; the column
states the fact either way, which is the part that was missing.

## Phase 8: the reassembler, and the mutant a proof had to name

`RSKeyTransport` was the eighth module and the ninth to get a code bridge — five
harnesses in `crates/rsk-usb/src/transport_refinement_kani.rs` over a projection
(`transport_assurance.rs`) that reads the real `Reassembler` fields and drives the
real `feed`. What the model counts in chunks the code counts in bytes; that is the
whole abstraction, and `Cap` chunks is `INIT_DATA + Cap * CONT_DATA` here.

`CTAP_MAX_MESSAGE` is `INIT_DATA + 2 * CONT_DATA` under `cfg(kani)` against the
shipped 128 continuations. Unlike the store's shrink this one was not a choice
between fast and slow: at the shipped width CBMC **ran out of memory**, so
bounding the posed pre-state while keeping the 7609-byte buffer was a dead end
rather than a slower road. The definition stays an EXPRESSION, so
`scripts/docs_constants.py` indexes no literal. `docs/protocol.md` and the frame
diagram retain the shipped 7609-byte limit. This is the coupling the store
pilot walked into an hour earlier. `rsk-device`'s only harnesses are the presence
arbitration and `firmware` does not build under Kani, so the shrink reaches
nothing else. What it stops covering is carried by a compile-time assertion about
the SHIPPED width: the buffer is a whole number of frames, which is what lets an
assembled message land exactly on `bcnt` instead of straddling it.

The five run in 0.18, 1.76, 3.03, 10.94 and 52.3 seconds, so `rsk-usb` stays in
the FAST tier with room.

### The mutant the tests could not reach, and why

Six mutations of `feed`'s guards, and the first pass killed five. The survivor was
the copy bound — `CONT_DATA.min(bcnt - cur)` relaxed to `CONT_DATA` — and the
reason is worth stating, because it is a property of the constant rather than of
the tests: **`CTAP_MAX_MESSAGE - INIT_DATA` divides by `CONT_DATA` exactly.** Every
continuation of a maximum-length message is therefore full, `bcnt - cur` is never
below `CONT_DATA`, and the `min` never bites. The edge test that drives a
full-size message is blind to it by construction.

Kani killed it, on two checks: the projection's own `cur <= bcnt` and a slice-index
panic. Only the first is at a state the machine reaches — a 100-byte message with
`cur = 57` leaves a 43-byte remainder, and without the bound `cur` steps to 116
past a `bcnt` of 100. The panic comes from a posed pre-state the reachable
`cur \in {57, 116, 175, …}` may never occupy. That is sound for a safety claim —
proving over a superset is stronger — but it means a counterexample can be
spurious, and the reachable half is the one that names the defect.

So the fix was a test, not a narrowing: `a_partial_last_frame_advances_by_its_
remainder_and_no_further` drives a message whose last frame is part-full, and the
mutation table is 6 of 6 at the PR gate. This is the first measured case in this
tree of the weekly proof catching what the pull-request suite could not, rather
than restating it.

## Phase 7: the store's cache half, and the FID next door

`RSKeyStore` has seven variables, and five of them were already covered: `val`,
`meta`, `dead`, `metaAbsent` and the FID map are the persistent side, which is
where `powercut.rs`'s four `*_landed` predicates, their Kani proofs and the
`power_cut` fuzz target already live — the module was lifted from them. The
in-RAM pair, `present` and `decided`, had nothing. They are private to `fs.rs`,
so no other crate's test reaches them; no power-cut oracle sees RAM; and their
clauses read as obvious. One of those obvious clauses — a faulted read cached as
a decided absence — is audit run-36, and it shipped.

Six harnesses in `crates/rsk-fs/src/store_refinement_kani.rs` close that half,
one per model action, over a projection (`store_assurance.rs`) that reads the
**real** bitmaps and calls the **real** primitives — a `#[path]` child of `fs.rs`,
so the private methods are reachable without widening them.

The content is the **second symbolic FID** every harness carries. The model says
`[present EXCEPT ![f] = …]` — one element moves, every other stands — while the
code reaches its bit through `fid >> 3` and `1 << (fid & 7)`. A shift that
disagreed would alias two files onto one bit, and a `mark_absent` on one would
read as a decided absence for the other: `NoFalseAbsent`'s disaster reached
through arithmetic instead of through a fault, and invisible to any single-FID
harness.

`FID_PRESENT_BYTES` is 3 under `cfg(kani)` and 8 KiB shipped. That is a measured
decision, not a convenience: at full width the writing harnesses cost 149, 273,
302, 520 and 794 seconds, two of them past `scripts/kani.sh`'s five-minute FAST
cap — whose own rule is to move the crate to SLOW, which would have taxed the
four half-second `powercut` rules for this pilot's arithmetic. At three bytes each
runs in 0.04–0.08 s. Three is the smallest width with both a within-byte and a
cross-byte neighbour, which is exactly what the aliasing clause needs, and the
harnesses take their domain from the constant rather than restating it.

What the shrink stops proving — that no FID can index past the map, which fell
out of the full-width runs as a discharged bounds check — is a compile-time
assertion now, and that is the stronger form: it is about the *shipped* width,
where a proof would only have covered the FIDs a harness enumerated.

`SEC-STORE-002` is `BOUNDED` on the strength of three of these. The other five —
`SEC-STORE-001`, `SEC-STORE-003`, `SEC-STORE-004`, `SEC-STORE-005` and
`SEC-STORE-006` — stay `MODELLED-ONLY`; "the other three" stood here and the
family has six members.

**The obvious way to bridge them was tried, and it is a copy compared to
itself.** Write the model's per-FID steps as Rust predicates — `Delete(f)`'s
`\E k \in 1..2` as `k1 || k2 || stutter`, and so on — then hold them against
`powercut.rs`'s four `*_landed` rules. Measured over a five-valued domain, wider
than any test would walk: **0 disagreements, for all four actions.** They are the
same boolean function. `delete_landed`'s `untouched` disjunct expands to
`stutter \/ k1` and its second disjunct IS `k2`; the conjuncts a comparison
"holds at their old value" to avoid cancelling are constantly true instead, and
mutating them away kills nothing.

The reason is in the module's own comments, and it says what a real bridge needs:

* `NoOrphanedMetadata` and `NoFalseMetaAbsent` are **step recorders**. A
  meta-only file — a `meta_add` with no `put` — legally has metadata and no
  value, so the violation is a record OUTLIVING a delete, not a state. A state
  predicate over one observed record is a strictly stronger, wrong claim, and it
  **panics on correct `Fs` behaviour**: a meta-only file whose delete is cut
  before the metadata write lands leaves exactly that shape, which the
  `power_cut` fuzz target can reach.
* `NoRecordLostToMetaWrite` is **cross-FID** — a `meta_add` of one FID dropping
  another's committed record. One `Record` cannot express it, and neither can
  `meta_add_landed`, so the two agree by shared blindness rather than by
  agreement.
* `dead` and `metaAbsent`, the two variables such a bridge would be named after,
  have no per-FID face at all.

So the persistent half needs a multi-FID projection with step recorders — the
same shape the module itself had to adopt — and not four more predicates. What
this attempt did leave behind is one power-cut shape nothing had driven: the
delete of a **meta-only** file, from both sides of the cut. Honest limit: every
mutation driven against it is killed by a sibling test as well; what it adds is
the state shape, which is the one the module singles out. `Scan`'s
truncated-walk clause needs a medium that can truncate rather than a bitmap, so
it stays a unit test. The full map and its limits are in
`docs/store-refinement.md`.
