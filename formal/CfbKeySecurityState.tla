-------------------------- MODULE CfbKeySecurityState --------------------------
(*****************************************************************************)
(* SPDX-License-Identifier: AGPL-3.0-only                                    *)
(* Copyright (C) 2026 cfb-Key contributors                                    *)
(*                                                                           *)
(* A model of cfb-Key's SECURITY STATE -- not of CTAP 2.3, not of the applets *)
(* and not of any wire format. It covers exactly the surface named in the    *)
(* mandate: PIN retries, the pinUvAuthToken and its permissions, rpId        *)
(* binding, the touch owner, the transport/channel owner, the reset window,  *)
(* the soft lock, the persistent gate records, and the position at which     *)
(* power is lost inside a multi-write sequence.                              *)
(*                                                                           *)
(* Every transition cites the Rust it models by file:line. Where the model   *)
(* deliberately abstracts (a clock replaced by nondeterminism, one           *)
(* credential per relying party), the comment says so. `formal/README.md`    *)
(* states what this does and does not cover; do not read a green TLC run as  *)
(* a claim about anything outside that list.                                 *)
(*                                                                           *)
(* THE METHOD. Each protected operation carries two predicates:              *)
(*   *Guard  -- what the Rust actually tests, mutable by a Bug* switch;      *)
(*   *Policy -- what the security requirement is, never mutated.             *)
(* When a Guard admits a step its Policy forbids, the step records the       *)
(* violated invariant's name in `viol`. That is what makes these invariants  *)
(* falsifiable rather than restatements of the code: the Bug* switches       *)
(* rebuild historical cfb-Key defects, and each one must make TLC produce a   *)
(* counterexample. An invariant no mutant can break is a test that cannot    *)
(* fail.                                                                     *)
(*****************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    RPs,                \* relying parties (>= 2 to exercise rpId binding)
    Channels,           \* CTAPHID channel ids (>= 2 to exercise walk ownership)
    MaxRetries,         \* models MAX_PIN_RETRIES = 8   (consts.rs[const MAX_PIN_RETRIES])
    MismatchLimit,      \* models PIN_MISMATCH_LIMIT = 3 (consts.rs[const PIN_MISMATCH_LIMIT])
    MaxClock,           \* coarse tick ceiling
    ResetWindow,        \* models RESET_WINDOW_MS = 10_000 (consts.rs[// display honors])
    \* A BUILD FACT, not a defect switch and not a scope: `--features always-uv`
    \* decides what the device comes up on and what a reset restores. Registered
    \* in assurance/assumptions.toml as AS-AUTH-2, and assigned both ways -- FALSE
    \* by every configuration the shipped image is about, TRUE by AlwaysUv.cfg.
    AlwaysUvShipped,
    \* A SCOPE, and the other arm of an assumption that was argued and never run.
    \* Registered in assurance/assumptions.toml; FALSE everywhere the tiers are
    \* about, TRUE in PermWide.cfg and in its mutant family. See PermSets.
    WidePerms,
    \* THE SECOND SCOPE OF THE SAME SHAPE. `gate.forceChange` is EF_MINPINLEN[1],
    \* a gate the module did not carry at all (PLAT-MODEL-010). FALSE leaves the
    \* flag FALSE for a whole run, so every configuration the tiers are about
    \* explores the state space it explored before. TRUE in ForceChange.cfg and in
    \* the two configurations of BugForceChangeIgnored, on the PermWide.cfg
    \* precedent: a gate reachable from every PIN-set state is a second copy of
    \* the space Shipped.cfg already pays for, and that count belongs to a
    \* generated region rather than to this comment.
    ForceChangeModelled

(* Mutation switches. All FALSE is the shipped tree. Each rebuilds one real  *)
(* defect; `formal/README.md` maps every switch to its commit or audit id.   *)
CONSTANTS
    BugResetGatesFirst,           \* reset.rs::wipe[is_fido_fid…sweep]   two-phase wipe order
    BugCredBeforeRp,              \* credential.rs::credential_store[// leaves an RP…Ok(()) }] registration order
    BugTokenSurvivesPinChange,    \* clientpin.rs::change_pin[ctx.state.reset_pin_uv_auth_token]  resetPinUvAuthToken
    BugSetPinKeepsPpuat,          \* clientpin.rs::set_pin[// No PIN…let res]
    BugChangePinKeepsPpuat,       \* clientpin.rs::change_pin[// power cut…let res]
    BugStopUsingKeepsPerms,       \* state.rs::stop_using_token[// state, permissions…}]  stopUsingPinUvAuthToken
    BugNoConsumeAfterUp,          \* state.rs::consume_after_user_presence[// The CTAP…}]  GHSA-wqjm-653g-hgw3
    \* the three below cite crates/cfbk-device/src/presence.rs -- the bare name
    \* also resolves to firmware/src/presence.rs since the arbitration was lifted
    BugUnscopedCancel,            \* crates/cfbk-device/src/presence.rs[fn request_cancel…}]
    BugTouchNotSpent,             \* crates/cfbk-device/src/presence.rs::wait[if board.pressed()…}], crates/cfbk-device/src/presence.rs::wait[self.spent = board.pressed()]
    BugSoftLockLostOnWarmReset,   \* crates/cfbk-device/src/lib.rs::persist_pin_lock[// Hand the clientPIN…pin_lock] PinLock across sys_reset
    BugWarmResetReopensWindow,    \* reset.rs::in_reset_window[fn in_reset_window…now_ms]  in_reset_window
    BugCmWalkIgnoresChannel,      \* state.rs[// leg of the RP…self.channel == channel && self.cred_counter <= self.cred_total]  may_walk_rps
    BugDeleteRpBeforeCred,        \* credmgmt.rs::delete_credential[ctx.fs .delete…rp_id_hash] deleteCredential order
    BugBackupSealedNotAGate,      \* reset.rs[// gate of the same shape…EF_BACKUP_SEALED )] is_fido_gate_fid (run-36)
    BugConsumeKeepsMcGa,          \* state.rs::consume_after_user_presence[if self.paut.in_use…}]  a narrowed 6.5.5.7 triad
    BugNoDropStaleCancelAtEntry,  \* crates/cfbk-device/src/presence.rs[fn set_wait_scope…}]
    BugWrongPinKeepsToken,        \* clientpin.rs::spend_and_verify_pin_hash[reset_pin_uv_auth_token]  the pre-E38 tree
    BugSeedDoesNotLead,           \* reset.rs::wipe[// seed leads…}] / fs.rs `first`, pre-0x08BF
    BugNoTouchRequired,           \* the presence gate on mc / ga
    BugStateResetAfterWipe,       \* reset.rs::wipe[// load_keydev…ctx.state.reset();] ctx.state.reset() ordering
    BugPanelCancelable,           \* the panel's half of request_cancel's scope test
    BugUnscopedOtpCancel,         \* crates/cfbk-device/src/presence.rs::cancel_otp_wait[== SCOPE_OTP…cancel_requested.store(true]
    BugLocalPinKeepsToken,        \* crates/cfbk-display/src/gates.rs::local_pin_gate[is_some_and]
    BugSetPinOverExisting,        \* clientpin.rs::set_pin[EF_PIN…}] setPIN over a live PIN
    BugHostPreemptsLocalWait,     \* the button's owner, taken by a host command
    BugLocalPinIgnoresBudget,     \* crates/cfbk-display/src/gates.rs::local_pin_gate[device_pin_retries_left…pin_retries_left(&mut fs), };]
    BugPpuatIsAGate,              \* eab4b5c: EF_PAUTHTOKEN in the deferred phase
    BugPinWriteBeforeRevoke,      \* clientpin.rs::set_pin[// No PIN…let res], clientpin.rs::change_pin[// step 15 calls…let res] -- the order
    \* The two halves of the token-less carve-out, one switch each, so a RED
    \* names which half was load-bearing -- the split TraceSecurity's own
    \* MutateUvNotRqd / MutateAlwaysUvArm already make one layer out.
    BugUvNotRqdIgnoresRk,         \* makecredential.rs::enforce_pin[if pin_set && req.rk…}] makeCredUvNotRqd
    BugTokenlessIgnoresAlwaysUv,  \* makecredential.rs::enforce_pin[if always_uv…}] the alwaysUv arm
    BugForceChangeIgnored         \* clientpin.rs::get_pin_token[if force_change_pending(ctx)…}]

(* Mutation switches for the LIVENESS properties. Kept apart from the set above *)
(* because they break no invariant -- a wedge is a perfectly safe state -- so    *)
(* listing them in the safety matrix would mean 3 mutants nothing catches.       *)
CONSTANTS
    BugAssertWedgesOnTimeout,     \* getassertion.rs: only a confirm completes it
    BugWaitScopeNotCleared,       \* worker.rs::handle_transport[SCOPE_NONE]  set_wait_scope(SCOPE_NONE)
    BugWalkNeverExpires           \* state.rs[fn expire_stale_sequences…}] expire_stale_sequences

(* A switch on the SHAPE of the fairness assumption rather than on a behaviour: *)
(* E160 verbatim, LocalCeremonyEnds folded back into OpAdvances, where          *)
(* WF over the disjunction lets the PIN ladder discharge a panel wait's         *)
(* obligation. It breaks an invariant, not a property, so it is neither a       *)
(* BUGS nor a LIVE_BUGS member and gets its own pair of configurations.         *)
CONSTANT BugFairnessFoldsLocalCeremony

(* A PROPOSED fix, not a defect: order phase 1 of the reset sweep so no EF_RP  *)
(* entry is dropped while its EF_CRED record is still live. The shipped        *)
(* `sweep` batches both in `for_each_key` order, which fs.rs::for_each_key[// A FID…// below does] documents *)
(* as store order rather than FID order, so the batch can delete the metadata  *)
(* first. TRUE models the fix; FALSE is the tree as it stands.                 *)
CONSTANT FixSweepDropsCredsBeforeRpEntries

(* Since 0x08C0 the early return in authorize_cm (credmgmt.rs::authorize_cm[if authorized_by_ppuat(ctx, proto, payload, param)…}])      *)
(* depends on the EF_PIN check in authorized_by_ppuat (credmgmt.rs::authorized_by_ppuat[if !ctx.fs.exists(EF_PIN)…}]). *)
(* Historical_E77 disables that check. Setting a PIN also clears leftover   *)
(* grants (clientpin.rs::set_pin[// No PIN…let res]).                                            *)
CONSTANT FixPpuatRequiresPin

NoOwner == "none"          \* SCOPE_NONE            (crates/cfbk-device/src/presence.rs[const SCOPE_NONE])
Fido    == "fido"          \* SCOPE_FIDO -- CTAPHID (crates/cfbk-device/src/presence.rs[const SCOPE_FIDO])
Ccid    == "ccid"          \* SCOPE_CCID -- CCID    (crates/cfbk-device/src/presence.rs[const SCOPE_CCID])
Otp     == "otp"           \* SCOPE_OTP             (crates/cfbk-device/src/presence.rs[// Yubico-OTP frame protocol…const SCOPE_OTP])

\* SCOPE_NONE with a wait OPEN. The firmware stores one byte for two states --
\* "no host request is in flight" and "an on-panel flow owns the button"
\* (crates/cfbk-device/src/presence.rs[// No host request…const SCOPE_NONE]) -- and they are different states:
\* request_cancel refuses in both, but only one of them can be ENDED by a touch.
\* Collapsing them left the panel unable to own a ceremony at all, so a physical
\* hold spent on an on-panel flow was invisible to the one-hold-one-ceremony rule
\* and E45's ruling -- the panel owns the session -- had nothing to be true of.
Panel   == "panel"

\* The transports a CTAP-shaped ceremony can arrive on. Otp and Panel are wait
\* OWNERS but not hosts of a makeCredential, so they are not in here.
Transports == {Fido, Ccid}
Owners     == Transports \cup {Otp, Panel, NoOwner}

NoRp   == "norp"           \* PinUvAuthToken.has_rp_id = FALSE (state.rs[pub has_rp_id: bool,])
NoChan == "nochan"

\* Relying parties and channels are interchangeable: no action, invariant or
\* initial state names a particular one, so a permutation maps behaviours to
\* behaviours and TLC may quotient by it. Safety configurations only -- its
\* liveness check is not sound under symmetry.
Symm == Permutations(RPs) \cup Permutations(Channels)

(* PERM_* bits, state.rs[const PERM_MC…const PERM_PCMR]. Five of the sixteen subsets, and the comment *)
(* here used to say they were "the sets a host actually asks for". Measured  *)
(* since, by driving client_pin over all 256 requestable permission bytes    *)
(* (clientpin_perms_tests.rs): ALL SIXTEEN are obtainable. 0x09 refuses `be` *)
(* and a `pcmr` travelling with anything else, and nothing else -- so        *)
(* {mc,cm}, {mc,acfg}, {ga} and eight more are one request away. The five    *)
(* are an under-approximation of eleven subsets, not a description.          *)
(*                                                                           *)
(* The wide domain is affordable but NOT in a shipped-scope configuration.   *)
(* Measured on AlwaysUv.cfg's own constants: 5 -> 16 costs x4.16 wall        *)
(* (527 s -> 2194 s) and x2.48 distinct states, which projects Shipped.cfg   *)
(* to ~7754 s and the safety tier past its CI ceiling. At one relying party  *)
(* it costs 559 s against that scope's own 142 s, and that is PermWide.cfg,  *)
(* which keeps two channels because scopes.txt holds that minimum for the    *)
(* invariant it checks. Every wide BASELINE run came back GREEN: the         *)
(* eleven missing subsets reach no violation at the three scopes measured.   *)
(*                                                                           *)
(* getPinToken 0x05 grants exactly {mc,ga} (clientpin.rs::get_pin_token[PERM_GA…let res]), and       *)
(* consume_after_user_presence leaves {} (lbw only, state.rs::consume_after_user_presence[PERM_LBW]).           *)
Perms    == {"mc", "ga", "cm", "acfg"}
PermSets == IF WidePerms
              THEN SUBSET Perms
              ELSE { {}, {"mc","ga"}, {"cm"}, {"acfg"}, {"ga","acfg"} }

Decisions == {"none", "confirm", "cancel", "timeout"}
OpKinds   == {"none", "assert", "register", "register-nd", "reset", "chpin",
              "setpin", "delcred"}

InvNames == { "NoAuthorizationBypass",
              "NoCrossTransportTouchConsumption",
              "NoTokenAfterInvalidation",
              "NoAccessibleSecretWithoutGate",
              "NoUnmanageableCredential",
              "ResetNeverWeakensSurvivingState" }

VARIABLES
    pin,    \* EF_PIN:  [set, retries, everSet]                (clientpin.rs[const PIN_FILE_LEN])
    \* The gate records: [ppuat, ppuatRec, ppuatStale, alwaysUv, backupSealed,
    \* forceChange].
    \* `ppuatRec` is EF_PAUTHTOKEN itself and `ppuat` is that record ISSUED to a
    \* platform. `ensure_seed` mints the record with no PIN behind it (ea63a56), and a
    \* record nobody was handed grants nobody anything, so the invariants read `ppuat`.
    \* `backupSealed` is EF_BACKUP_SEALED and it runs the other way round from
    \* the rest: its ABSENCE is the permissive state (reset.rs[// gate of the same shape…EF_BACKUP_SEALED )]), so what
    \* a torn wipe can re-open is a window the owner had closed.
    gate,   \*                                                 (reset.rs[// The FIDO records…EF_BACKUP_SEALED ) }])
    \* The secrets: [cred, rpent, seed]. `cred` and `rpent` are the records that
    \* still OPEN, not the records that still occupy a slot: every credential box,
    \* rpId box and EF_RP domain is sealed under the seed, and `credential_load` /
    \* `for_each_rp` are the chokepoints every reader goes through (a430f2d). So
    \* deleting the seed empties both here while the flash records remain, which
    \* is exactly what the shipped wipe buys and the only thing these invariants
    \* can be about -- an unopenable record is neither usable nor manageable.
    store,  \*                                                  (reset.rs::is_fido_fid[// file plus…}])
    lock,   \* the soft lock: [soft, mism, policyMism]         (state.rs[struct PinLock…}])
    tok,    \* device-side session token: [live, perms, rp]    (state.rs[struct PinUvAuthToken…}])
    plat,   \* the platform's copy: [held, verifies, revoked]  (ghost + wire)
    pres,   \* presence: [scope,cancelReq,cancelBy,granted,pressing,spent,usedBy]
    walk,   \* credentialManagement enumerate cursor: [open, chan] (state.rs[struct CredMgmtState])
    sys,    \* [warmBoot, clock]                               (state.rs::new[ephemeral…mse: None,])
    op,     \* the in-flight multi-flash-write sequence: [kind, t, rp, step]
    \* Ghost snapshot taken when a reset's touch lands:
    \* [seen, pin, auv, surv, seed, sealed]. `surv` starts as the credentials
    \* that existed then and only ever SHRINKS, as the sweep deletes them. It
    \* must not grow on a later registration, or the relational claim would
    \* blame the reset for a credential created after it -- on a key whose PIN
    \* the user knowingly erased. `seed` is the same discipline for the master
    \* seed: TRUE while the OWNER's seed is still the live one, cleared the
    \* moment the sweep deletes it, so a seed a boot regenerated afterwards is
    \* never mistaken for the one the reset was handed.
    snap,
    upSpent,\* ghost: a user-presence test has been spent since the token issued
    viol,   \* ghost: the set of invariant names some step has violated
    \* `state.keydev_dec` (state.rs[// UNLOCK…pub keydev_dec:]): the seed a vendor UNLOCK decrypted
    \* into RAM on a soft-locked device. NOT a second seed -- it is the SAME
    \* owner's seed by another route, and `Ctx::load_keydev` PREFERS it
    \* (crates/cfbk-fido/src/lib.rs[fn load_keydev…}]), so deleting the flash record does
    \* not end reachability
    \* while this stands. That preference is the whole of E110: the model used to
    \* have only the flash record, so a wipe whose flash half succeeded read as
    \* "the seed is gone" when the power cycle was still running on this copy.
    ram

vars == << pin, gate, store, lock, tok, plat, pres, walk, sys, op, snap,
           upSpent, viol, ram >>

NoOp == [kind |-> "none", t |-> NoOwner, rp |-> NoRp, step |-> 0]

\* Retiring the reset snapshot. ResetNeverWeakensSurvivingState compares the
\* state a reset was handed against the state the RESET produced, so any later
\* AUTHORIZED gate change -- an authenticatorConfig toggling alwaysUv, a
\* setPIN, a changePIN -- ends the comparison. Without this the claim would
\* blame a torn reset for a decision the owner made afterwards with a token.
NoSnap == [seen |-> FALSE, pin |-> FALSE, auv |-> FALSE, surv |-> {},
           seed |-> FALSE, sealed |-> FALSE]

TypeOK ==
    /\ pin   \in [set: BOOLEAN, retries: 0..MaxRetries, everSet: BOOLEAN]
    /\ gate  \in [ppuat: BOOLEAN, ppuatRec: BOOLEAN, ppuatStale: BOOLEAN,
                  alwaysUv: BOOLEAN, backupSealed: BOOLEAN, forceChange: BOOLEAN]
    /\ store \in [cred: SUBSET RPs, rpent: SUBSET RPs, seed: BOOLEAN]
    /\ lock  \in [soft: BOOLEAN, mism: 0..MismatchLimit,
                  policyMism: 0..MismatchLimit]
    /\ tok   \in [live: BOOLEAN, perms: PermSets, rp: RPs \cup {NoRp}]
    /\ plat  \in [held: BOOLEAN, verifies: BOOLEAN, revoked: BOOLEAN]
    /\ pres  \in [scope: Owners, cancelReq: BOOLEAN,
                  cancelBy: Owners, granted: Decisions,
                  pressing: BOOLEAN, spent: BOOLEAN,
                  usedBy: Owners]
    /\ walk  \in [open: BOOLEAN, chan: Channels \cup {NoChan}]
    /\ sys   \in [warmBoot: BOOLEAN, clock: 0..MaxClock]
    /\ op    \in [kind: OpKinds, t: Owners,
                  rp: RPs \cup {NoRp}, step: 0..3]
    /\ snap  \in [seen: BOOLEAN, pin: BOOLEAN, auv: BOOLEAN,
                  surv: SUBSET RPs, seed: BOOLEAN, sealed: BOOLEAN]
    /\ upSpent \in BOOLEAN
    /\ viol  \in SUBSET InvNames
    /\ ram   \in BOOLEAN

Init ==
    /\ pin   = [set |-> FALSE, retries |-> MaxRetries, everSet |-> FALSE]
    \* alwaysUv's COMPILED default, not a state choice: `--features always-uv`
    \* is what the device comes up on and what a reset restores it to.
    \* The record exists from provisioning: `ensure_seed` mints it beside the seed
    \* (seed.rs::ensure_seed[// getInfo 0x19/0x1E…let mut tok]), and no platform has been handed it yet.
    /\ gate  = [ppuat |-> FALSE, ppuatRec |-> TRUE, ppuatStale |-> FALSE,
                alwaysUv |-> AlwaysUvShipped, backupSealed |-> FALSE,
                forceChange |-> FALSE]
    /\ store = [cred |-> {}, rpent |-> {}, seed |-> TRUE]
    /\ lock  = [soft |-> FALSE, mism |-> 0, policyMism |-> 0]
    /\ tok   = [live |-> FALSE, perms |-> {}, rp |-> NoRp]
    /\ plat  = [held |-> FALSE, verifies |-> FALSE, revoked |-> FALSE]
    /\ pres  = [scope |-> NoOwner, cancelReq |-> FALSE, cancelBy |-> NoOwner,
                granted |-> "none", pressing |-> FALSE, spent |-> FALSE,
                usedBy |-> NoOwner]
    /\ walk  = [open |-> FALSE, chan |-> NoChan]
    /\ sys   = [warmBoot |-> FALSE, clock |-> 0]
    /\ op    = NoOp
    /\ snap  = NoSnap
    /\ upSpent = FALSE
    /\ viol  = {}
    /\ ram   = FALSE

(***************************************************************************)
(* The seed's TWO homes. Every credential box, rpId box, credBlob,          *)
(* hmac-secret key and large-blob key is derived from the device seed       *)
(* (reset.rs[// two flash…const FIDO_SEED_FIDS]), and `Ctx::load_keydev` reads it from RAM first and   *)
(* flash second (crates/cfbk-fido/src/lib.rs[fn load_keydev…}]). So "the records still *)
(* open" is a claim                                                         *)
(* about BOTH, and the wipe's own claim -- that what a tear leaves behind is *)
(* undecryptable -- holds only once the last copy is gone.                   *)
(***************************************************************************)

SeedReachable == store.seed \/ ram

\* What is left openable once `reach` is the whole truth about the seed. The
\* records themselves stay on flash either way; `store.cred` / `store.rpent`
\* mean the records that still OPEN, so losing the last copy empties them and
\* takes the reset snapshot's survivors with it.
KeepOpen(s, reach) == IF reach THEN s ELSE [s EXCEPT !.cred = {}, !.rpent = {}]
KeepSurv(sn, reach) == IF reach THEN sn
                                ELSE [sn EXCEPT !.seed = FALSE, !.surv = {}]

(***************************************************************************)
(* Presence -- one physical button serves every applet, so the wait carries *)
(* an owner. crates/cfbk-device/src/presence.rs[// No host request…// level-triggered press], crates/cfbk-device/src/presence.rs[// transport arrives…break; }].            *)
(***************************************************************************)

Idle == op.kind = "none"
WaitOpen == pres.scope # NoOwner /\ pres.granted = "none"

\* ONE BUTTON, ONE CEREMONY: a host command may not open a wait over one that is
\* already running. The worker is synchronous and the panel yields to a queued
\* host command only outside a hold (crates/cfbk-display/src/lib.rs[// Minimum time…const UI_YIELD_FLOOR_MS]), so
\* the firmware never reassigns WAIT_SCOPE out from under a live ceremony.
\*
\* FOUR sites carry it: RegisterStart, AssertStart, ResetStart and
\* LocalCeremonyStart. BugHostPreemptsLocalWait keeps the name of the case it was
\* found on -- a host command over a live on-panel ceremony -- and loosens all
\* four, because it is one rule with one meaning.
\*
\* This was an enabling conjunct on all three *Start actions and nothing more,
\* which is the family that hid the presence gate over 9 658 460 states: a step
\* that is merely never ENABLED cannot notice a build that stopped refusing.
\* Removing it let a host command take the button from a live on-panel ceremony
\* and left the reachable space BIT-IDENTICAL at 79 985 500 -- zero new states,
\* because OpenWaitFor overwrites scope, cancelReq, cancelBy and granted, so
\* nothing was left to record who owned the wait first. That is E45's ruling
\* having nothing to be true of, one layer up from the cancel.
ButtonFreeGuard  == IF BugHostPreemptsLocalWait THEN TRUE
                                                ELSE pres.scope = NoOwner
ButtonFreePolicy == pres.scope = NoOwner

\* Dispatch scope entry clears an older cancel (crates/cfbk-device/src/presence.rs[fn set_wait_scope…}]).
\* OpenWaitFor combines dispatch start and wait opening; early current-request
\* cancellation is covered by host tests outside this abstraction.
OpenWaitFor(t) ==
    IF BugNoDropStaleCancelAtEntry
      THEN [pres EXCEPT !.scope = t, !.granted = "none"]
      ELSE [pres EXCEPT !.scope = t, !.cancelReq = FALSE, !.cancelBy = NoOwner,
                        !.granted = "none"]

\* The dispatch is over; set_wait_scope(SCOPE_NONE) so an on-panel ceremony is
\* nobody's to cancel (crates/cfbk-device/src/presence.rs[fn set_wait_scope…}]), and
\* :226 clears a cancel that raced in.
ClosedWait(p) ==
    IF BugWaitScopeNotCleared
      THEN [p EXCEPT !.cancelReq = FALSE, !.cancelBy = NoOwner,
                     !.granted = "none"]
      ELSE [p EXCEPT !.scope = NoOwner, !.cancelReq = FALSE,
                     !.cancelBy = NoOwner, !.granted = "none"]

\* The user's finger. PressUp clears `spent` exactly as
\* crates/cfbk-device/src/presence.rs::wait[self.spent = false;] does.
\* `usedBy` is a ghost naming the transport that has already been served by the
\* CURRENT continuous hold, so it is cleared by every release: a second press
\* is a second consent, and only an uninterrupted hold can be double-spent.
PressDown ==
    /\ ~pres.pressing
    /\ pres' = [pres EXCEPT !.pressing = TRUE, !.usedBy = NoOwner]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, op, snap,
                    upSpent, viol, ram >>

PressUp ==
    /\ pres.pressing
    /\ pres' = [pres EXCEPT !.pressing = FALSE, !.spent = FALSE,
                            !.usedBy = NoOwner]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, op, snap,
                    upSpent, viol, ram >>

\* CTAPHID_CANCEL for the channel being processed. cfbk-usb ctaphid.rs::run_with_keepalive[watch.expose()…= monitor;]
\* raises it; crates/cfbk-device/src/presence.rs[fn request_cancel…}] is the scope check that decides
\* whether it may end THIS wait. Only the CTAPHID transport can send one.
\* E45's ruling in one line: request_cancel accepts ONLY while the wait it would
\* end belongs to CTAPHID, so a host cancel is a no-op against a CCID ceremony,
\* an OTP one, and an on-panel one -- "an on-panel ceremony is nobody's to
\* cancel". BugPanelCancelable loosens exactly the panel half of that test, which
\* is the narrow mistake somebody could make while keeping the CCID half.
CancelGuard  == IF BugUnscopedCancel THEN TRUE
                ELSE IF BugPanelCancelable THEN pres.scope \in {Fido, Panel}
                ELSE pres.scope = Fido
HostCancel ==
    /\ WaitOpen
    /\ CancelGuard
    /\ pres' = [pres EXCEPT !.cancelReq = TRUE, !.cancelBy = Fido]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, op, snap,
                    upSpent, viol, ram >>

\* WAIT_SCOPE is set around the whole DISPATCH (worker.rs::handle_transport[set_wait_scope…SCOPE_OTP, });]), not around
\* the touch wait, so Arbiter::request_cancel accepts a cancel during a FIDO
\* command that never opens one -- getInfo, a denied CBOR, getAssertion up:false.
\* Without the scope-boundary clear, a cancellation from that dispatch
\* can survive into the next request; OpenWaitFor models the boundary clear.
\* Modelling the cancel as raisable ONLY inside an open wait made that defence
\* look redundant. Wider than the firmware in one direction (a CCID dispatch
\* holds SCOPE_CCID, which request_cancel refuses) -- sound for safety.
HostCancelLatched ==
    /\ pres.scope = NoOwner
    /\ ~pres.cancelReq
    /\ pres' = [pres EXCEPT !.cancelReq = TRUE, !.cancelBy = Fido]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, op, snap,
                    upSpent, viol, ram >>

\* crates/cfbk-device/src/presence.rs::wait[if board.pressed()…Outcome::Confirmed; }]: a press the previous
\* ceremony already consumed is not
\* consent for this one. `stillHeld` is the debounce at :277-288 giving up with
\* the finger down (TRUE) or the user releasing (FALSE); both are reachable.
TouchConfirm ==
    /\ WaitOpen
    /\ pres.pressing
    /\ ~pres.spent
    /\ \E stillHeld \in BOOLEAN :
         pres' = [pres EXCEPT !.granted = "confirm",
                              !.pressing = stillHeld,
                              !.spent = IF BugTouchNotSpent THEN FALSE
                                                            ELSE stillHeld,
                              !.usedBy = IF stillHeld THEN pres.scope
                                                      ELSE NoOwner]
    \* One physical hold may satisfy at most one transport's ceremony.
    /\ viol' = IF pres.usedBy \in {NoOwner, pres.scope}
                 THEN viol
                 ELSE viol \cup {"NoCrossTransportTouchConsumption"}
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, op, snap,
                    upSpent, ram >>

\* crates/cfbk-device/src/presence.rs::wait[self.spent = false;…Outcome::Cancelled; }]. A cancel raised by
\* transport A must never end a wait
\* owned by transport B.
TouchCancel ==
    /\ WaitOpen
    /\ pres.cancelReq
    /\ pres' = [pres EXCEPT !.granted = "cancel"]
    /\ viol' = IF pres.cancelBy = pres.scope
                 THEN viol
                 ELSE viol \cup {"NoCrossTransportTouchConsumption"}
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, op, snap,
                    upSpent, ram >>

\* crates/cfbk-device/src/presence.rs::wait[if board.now_us().wrapping_sub(start) >= timeout_us…}]. Modelled as always
\* enabled rather than tied to the
\* clock: an over-approximation (more behaviours), sound for safety.
TouchTimeout ==
    /\ WaitOpen
    /\ pres' = [pres EXCEPT !.granted = "timeout"]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, op, snap,
                    upSpent, viol, ram >>

\* THE PANEL AND THE OTP FRAME PROTOCOL ALSO OPEN WAITS, and neither is a host's
\* to cancel. An on-panel ceremony -- Settings, Backup's reveal-recovery hold,
\* the Passkeys delete -- runs BETWEEN dispatches, where the worker has left
\* WAIT_SCOPE at SCOPE_NONE (firmware/src/worker.rs::handle_transport[// wait started…SCOPE_NONE]); an OTP frame's wait
\* runs under SCOPE_OTP (firmware/src/worker.rs::handle_otp_hid[// Scope any touch…SCOPE_OTP]). The shared dispatch
\* boundary clears older cancels for both button and panel builds. OpenWaitFor
\* models that boundary; BugNoDropStaleCancelAtEntry removes its clear.
\*
\* NARROWER than a display build in one way, stated because it is the risk
\* direction: that build compiles ButtonWait out entirely
\* (firmware/src/presence.rs[// User presence…}]) and the panel's own release debounce takes
\* over the `spent` latch, so the model keeps a defence the display build
\* implements somewhere else rather than one it does not have.
\* THE FOURTH SITE OF THE SAME RULE, and it was the one still written as a bare
\* conjunct after the other three got their Policy. `pres.scope = NoOwner` here
\* is one-hold-one-ceremony seen from the panel's side; removing it let an OTP
\* frame take the button from a live on-panel flow and back, and left the
\* reachable space BIT-IDENTICAL at 7 903 336 states (reduced constants) with
\* 4.8 M extra transitions -- the same mechanism as the host half, since
\* OpenWaitFor overwrites scope, cancelReq, cancelBy and granted and leaves
\* nothing to record who held it first.
LocalCeremonyStart(o) ==
    /\ Idle
    /\ ButtonFreeGuard
    /\ viol' = IF ButtonFreePolicy THEN viol
                                   ELSE viol \cup {"NoAuthorizationBypass"}
    /\ pres' = OpenWaitFor(o)
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, op, snap,
                    upSpent, ram >>

\* The ceremony ends and WAIT_SCOPE goes back to SCOPE_NONE.
LocalCeremonyEnds ==
    /\ pres.scope \in {Otp, Panel}
    /\ pres.granted # "none"
    /\ pres' = ClosedWait(pres)
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, op, snap,
                    upSpent, viol, ram >>

\* cancel_otp_wait (crates/cfbk-device/src/presence.rs::cancel_otp_wait[// command reads…}]): the host's dummy
\* 0x8f write, or a frame that supersedes the wait, ends an OTP ceremony. It is a
\* SECOND writer of the same `cancel_requested` AtomicBool the CTAPHID door
\* writes, and the only thing keeping the two apart is its own scope test -- the
\* same shape of defence, in a different function, which is why it needs its own
\* mutant rather than riding BugUnscopedCancel.
OtpCancelGuard == IF BugUnscopedOtpCancel THEN TRUE ELSE pres.scope = Otp
OtpCancelWait ==
    /\ WaitOpen
    /\ OtpCancelGuard
    /\ pres' = [pres EXCEPT !.cancelReq = TRUE, !.cancelBy = Otp]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, op, snap,
                    upSpent, viol, ram >>

(***************************************************************************)
(* Authorization. Guard = the Rust; Policy = the requirement.              *)
(***************************************************************************)

\* THE FOUR CALL SITES DO NOT TEST THE SAME THING, and the difference is
\* load-bearing. makeCredential (makecredential.rs::enforce_pin[!ctx.state.verify_token…!ctx.state.user_verified()]) and getAssertion
\* (getassertion.rs::enforce_pin[!ctx.state.verify_token…rp_id_hash != *rp_id_hash]) test the MAC, `user_verified()` -- which is
\* `in_use && user_verified` (state.rs[fn user_verified…}]) -- the permission bit and the
\* rpId binding. authenticatorConfig (config.rs::authenticator_config[verify_token…PERM_ACFG == 0 {]) and
\* credentialManagement (credmgmt.rs::verify_cm_token[!state.verify_token(proto, payload, param) || state.paut.permissions & PERM_CM]) test the MAC and the permission bit
\* ONLY: neither consults `in_use`.
\*
\* So for those two the sole thing separating a stopped or expired token from a
\* live authorization is that stopUsingPinUvAuthToken ALSO zeroes the
\* permissions (state.rs::stop_using_token[self.paut.in_use = false;…self.paut.permissions = 0;]). `verify_token` is a MAC over bytes that stay
\* put, so it keeps succeeding. Modelling one uniform guard hid that, and hid
\* the BugStopUsingKeepsPerms mutant with it.
TokenGuardUv(p, rp) ==
    /\ plat.held /\ plat.verifies
    /\ tok.live                            \* user_verified(): in_use && uv
    /\ p \in tok.perms
    /\ (tok.rp = NoRp \/ tok.rp = rp)      \* getassertion.rs::enforce_pin[has_rp_id && ctx.state.paut.rp_id_hash] rpId binding

\* config.rs::authenticator_config[verify_token…PERM_ACFG == 0 {] / credmgmt.rs::verify_cm_token[!state.verify_token(proto, payload, param) || state.paut.permissions & PERM_CM] -- no `in_use` conjunct exists here.
TokenGuardBare(p, rp) ==
    /\ plat.held /\ plat.verifies
    /\ p \in tok.perms
    /\ (tok.rp = NoRp \/ tok.rp = rp)

\* The requirement: same, but keyed on whether the grant has been revoked
\* rather than on whether the device happened to rotate the bytes.
TokenPolicy(p, rp) ==
    /\ plat.held /\ ~plat.revoked
    /\ tok.live
    /\ p \in tok.perms
    /\ (tok.rp = NoRp \/ tok.rp = rp)

\* OpGuard models the UV-required subset when a PIN is set or alwaysUv is on.
\* Without a token, getassertion.rs::enforce_pin[None => {…Ok(UvOutcome::NONE) }] applies alwaysUv only for up:true.
\* AssertStart omits built-in UV and the path returning UvOutcome::NONE
\* with a PIN set.
UvRequired == pin.set \/ gate.alwaysUv

OpGuard(p, rp)  == IF UvRequired THEN TokenGuardUv(p, rp) ELSE TRUE
OpPolicy(p, rp) == IF UvRequired THEN TokenPolicy(p, rp) ELSE TRUE

\* THE TOKEN-LESS CARVE-OUT -- makecredential.rs::enforce_pin[None => {…Ok(UvOutcome::NONE)], the `None` arm of
\* `enforce_pin`, which `assurance/token_refinement.toml` owns as the `UseMc`
\* volatile writer and outcome producer. `disc` is the request's `rk`, an INPUT
\* and not state, which is why the two arms below are a function of it:
\*   makecredential.rs::enforce_pin[if always_uv…}] -- CTAP 2.1 6.1.2 steps 6.2/6.4: alwaysUv with no
\*     way to verify refuses whatever `rk` says;
\*   makecredential.rs::enforce_pin[if pin_set && req.rk…}] -- steps 7/10, makeCredUvNotRqd: with a PIN set a
\*     DISCOVERABLE credential still needs a token, a non-discoverable one does
\*     not (issue #51).
\* Step 6.3's third arm -- a pad UPGRADES a token-less request to built-in UV
\* rather than refusing it -- is out of scope with the rest of built-in UV, and
\* the guard is sound without it only because this model is the BUTTON build:
\* `builtin_uv_enabled` is false there, so :589 never takes.
\*
\* Guard and Policy, not one predicate, for the reason ConfigGuard/ConfigPolicy
\* gives: the Guard is what the Rust tests and the switches live in it, the
\* Policy is what 6.1.2 requires and nothing mutates it. Fold them together and
\* both mutants below become unfalsifiable -- a widened gate would simply widen
\* the requirement with it.
McTokenlessGuard(disc) ==
    /\ (BugTokenlessIgnoresAlwaysUv \/ ~gate.alwaysUv)
    /\ (BugUvNotRqdIgnoresRk \/ ~(pin.set /\ disc))
    \* `in_use`, and it is the ONE conjunct that is not in the cited Rust. The
    \* carve-out itself does not test it; what does is state.rs::consume_after_user_presence[if self.paut.in_use], where
    \* `consume_after_user_presence` is a no-op unless a token is in use. Above
    \* that line the ND touch SPENDS a live token without binding it -- an
    \* `Ops` edge tier A has no word for, its `UseMc` requiring both
    \* `permissionMc` and the rpId binding this path never makes. So the model
    \* takes the states where the two agree exactly and leaves the other as a
    \* named narrowing (formal/README.md), rather than guessing at a refinement.
    /\ ~tok.live

\* The requirement, with the scope conjunct MIRRORED rather than dropped: taking
\* `~tok.live` out of the Guard alone would then read as a bypass at every such
\* step, which is the right answer -- that widening owes tier A an `Ops` edge
\* first, and this is what refuses to let it land quietly.
McTokenlessPolicy(disc) == ~gate.alwaysUv /\ ~(pin.set /\ disc) /\ ~tok.live

\* The names ONE admitted-but-unauthorized token step records. The four sibling
\* call sites used to disagree -- makeCredential/getAssertion wrote both,
\* authenticatorConfig only the first, the two credentialManagement sites only
\* the second -- so a Solo_* run coming back green meant either "not violated"
\* or "violated under the other name", and there was no way to tell which.
\* Every one of them is a protected operation, so a step its Policy forbids is
\* NoAuthorizationBypass; it is ALSO NoTokenAfterInvalidation exactly when what
\* got through was a grant the device had already retired or revoked.
TokenBypass ==
    {"NoAuthorizationBypass"}
      \cup (IF tok.live /\ ~plat.revoked
              THEN {} ELSE {"NoTokenAfterInvalidation"})

\* CTAP 2.1 6.5.5.7 post-user-presence triad (state.rs::consume_after_user_presence[// The CTAP…}]). Spending the
\* token down to largeBlobWrite is what stops a follow-on authenticatorConfig
\* riding the touch that a getAssertion just collected (GHSA-wqjm-653g-hgw3).
\* BugConsumeKeepsMcGa is the narrow fix somebody could have written for that
\* advisory instead: strip the config-carrying permissions and leave the
\* getPinToken 0x05 pair standing, so a SECOND assertion still rides the touch
\* the first one collected. It is here because the model could not see it --
\* `upSpent` had exactly one reader, ConfigPolicy.
ConsumedTok ==
    IF BugNoConsumeAfterUp \/ ~tok.live
      THEN tok
      ELSE IF BugConsumeKeepsMcGa /\ tok.perms = {"mc", "ga"}
             THEN tok
             ELSE [tok EXCEPT !.perms = {}]

\* makeCredential/getAssertion bind an unbound pinUvAuthToken to the request's
\* rpId before consuming its permissions (makecredential.rs::enforce_pin[!ctx.state.paut.has_rp_id…has_rp_id = true],
\* getassertion.rs::enforce_pin[if !ctx.state.paut.has_rp_id…}]).
BoundConsumedTok(r) ==
    LET consumed == ConsumedTok IN
      IF tok.live /\ tok.rp = NoRp
        THEN [consumed EXCEPT !.rp = r]
        ELSE consumed

(***************************************************************************)
(* clientPIN. clientpin.rs[fn get_pin_token…}] (getPinToken) and clientpin.rs[fn spend_and_verify_pin_hash…}] (the verify). *)
(***************************************************************************)

\* clientpin.rs::get_pin_token[pin_set_and_unblocked…PinAuthBlocked); }] -- a PIN must exist, have budget, and the RAM soft lock
\* must not be engaged. clientpin.rs::spend_and_verify_pin_hash[if pin_data[0] == 0…}] self-defends the decrement at zero.
PinAttemptEnabled == pin.set /\ pin.retries > 0 /\ ~lock.soft

\* The requirement the soft lock encodes: after MismatchLimit consecutive
\* mismatches no further attempt is accepted until a REAL power cycle. The
\* policy counter is cleared only by PowerCut, never by a host-requested warm
\* reset -- which is the whole point of crates/cfbk-device/src/lib.rs::persist_pin_lock[// Hand the clientPIN…pin_lock].
PinAttemptPolicy == pin.set /\ pin.retries > 0 /\ lock.policyMism < MismatchLimit

\* EF_MINPINLEN[1], the forced-PIN-change flag, and it is a GATE: while it stands
\* all three token doors refuse AFTER the PIN has verified. Two are this module's
\* -- both subcommands of get_pin_token, clientpin.rs::get_pin_token[if force_change_pending(ctx)…}] -- and the third is
\* the built-in-UV door at crates/cfbk-fido/src/clientpin.rs::get_uv_token[if force_change_pending(ctx)…}], which has no
\* action here at all, so neither the guard nor its switch models it.
\*
\* WHO CLEARS IT, read rather than assumed. changePIN does (clientpin.rs::change_pin[clear_force_change(ctx.fs)?;]) and
\* the PANEL's own set/change does (clientpin.rs::store_local_pin[let _ = clear_force_change(fs);], inside store_local_pin --
\* a flow this module has no action for). The host setPIN does NOT: store_new_pin
\* touches no EF_MINPINLEN byte, so a PIN established over a standing flag leaves
\* it standing. A first draft cleared it in SetPinWrite, which was a transition
\* with no code behind it, and review found that, not a gate.
\*
\* setMinPINLength sets it over a PIN that exists and, in the SAME branch, ends
\* the session token and the persistent grant (config.rs::set_min_pin_length[if force_change && !pin_set…CtapError::Other)?; }]). The module
\* carried three conjuncts where the code has four until PLAT-MODEL-010 measured
\* the gap, and a defect that waives the pending change is a live token.
TokenIssuanceGuard  == IF BugForceChangeIgnored THEN TRUE ELSE ~gate.forceChange
TokenIssuancePolicy == ~gate.forceChange

\* clientpin.rs::spend_and_verify_pin_hash[ctx.fs .put(EF_PIN…put_over(EF_PIN, &pin_data, rearmed.as_ref())]. The lockout ladder: spend, read back, compare.
\* `policy` is the SECOND refusal, and it belongs to the issuing doors rather
\* than to the ladder: the forced-change check runs after the verify, costs no
\* retry, and the change door -- which is how the flag is cleared -- must not
\* carry it. Folding it into PinAttemptPolicy would refuse the only way out.
PinAttempt(correct, policy) ==
    /\ Idle
    /\ PinAttemptEnabled
    /\ viol' = IF PinAttemptPolicy /\ policy THEN viol
                                   ELSE viol \cup {"NoAuthorizationBypass"}
    /\ IF correct
         THEN \* clientpin.rs::spend_and_verify_pin_hash[MAX_PIN_RETRIES…ctx.fs] reset the budget and the mismatch batch.
              /\ pin' = [pin EXCEPT !.retries = MaxRetries]
              /\ lock' = [soft |-> FALSE, mism |-> 0, policyMism |-> 0]
         ELSE LET r == pin.retries - 1 IN
              /\ pin' = [pin EXCEPT !.retries = r]
              /\ lock' = IF r = 0
                           THEN lock            \* clientpin.rs::spend_and_verify_pin_hash[if retries == 0…}] hard lock
                           ELSE [lock EXCEPT
                                   !.mism = lock.mism + 1,
                                   !.policyMism =
                                      IF lock.policyMism < MismatchLimit
                                        THEN lock.policyMism + 1
                                        ELSE lock.policyMism,
                                   !.soft = (lock.mism + 1) >= MismatchLimit]

\* getPinUvAuthTokenUsingPinWithPermissions: a correct PIN mints a fresh
\* session token (clientpin.rs::issue_token[// Note says…Secret]) and resets the credMgmt cursor
\* (state.rs::reset_pin_uv_auth_token[// random token…}]).
GetPinToken(ps, r) ==
    /\ PinAttempt(TRUE, TokenIssuancePolicy)
    /\ TokenIssuanceGuard
    /\ ps \in PermSets
    /\ r \in RPs \cup {NoRp}
    /\ tok'  = [live |-> TRUE, perms |-> ps, rp |-> r]
    /\ plat' = [held |-> TRUE, verifies |-> TRUE, revoked |-> FALSE]
    /\ walk' = [open |-> FALSE, chan |-> NoChan]
    /\ upSpent' = FALSE
    /\ UNCHANGED << gate, store, pres, sys, op, snap, ram >>

\* clientpin.rs::spend_and_verify_pin_hash[ctx.state.regenerate(ctx.rng);] regenerates the ECDH key on a mismatch and clientpin.rs::spend_and_verify_pin_hash[reset_pin_uv_auth_token] drops any
\* outstanding pinUvAuthToken with it, through all three doors -- measured off a
\* YubiKey rather than taken from the spec, and it is the safe direction. The
\* model used to say the token was untouched here, which is the tree as it stood
\* BEFORE that landed; BugWrongPinKeepsToken is that tree.
WrongPin ==
    /\ PinAttempt(FALSE, TRUE)
    /\ tok'  = IF BugWrongPinKeepsToken
                 THEN tok ELSE [live |-> FALSE, perms |-> {}, rp |-> NoRp]
    /\ plat' = [plat EXCEPT !.verifies = IF BugWrongPinKeepsToken
                                           THEN plat.verifies ELSE FALSE,
                            !.revoked = TRUE]
    \* reset_pin_uv_auth_token calls cm.reset() (state.rs::reset_pin_uv_auth_token[self.cm.reset();]): the cursor dies
    \* with the token that granted it.
    /\ walk' = IF BugWrongPinKeepsToken THEN walk
                                        ELSE [open |-> FALSE, chan |-> NoChan]
    /\ UNCHANGED << gate, store, pres, sys, op, snap, upSpent, ram >>

\* getPinUvAuthTokenUsingPinWithPermissions with `pcmr`: hands the platform the
\* PERSISTENT token, minting the record first if none exists (clientpin.rs::issue_token[// persistent token…} else {],
\* `ensure_ppuat`). The persistent grant also requires EF_PIN (credmgmt.rs::authorized_by_ppuat[// Whether the MAC…load_ppuat]).
MintPpuat ==
    /\ PinAttempt(TRUE, TokenIssuancePolicy)
    /\ TokenIssuanceGuard
    /\ gate' = [gate EXCEPT !.ppuat = TRUE, !.ppuatRec = TRUE, !.ppuatStale = FALSE]
    /\ UNCHANGED << store, tok, plat, pres, walk, sys, op, snap, upSpent,
                    ram >>

(***************************************************************************)
(* THE PANEL'S PIN PAD IS A FOURTH DOOR ONTO EF_PIN.                       *)
(* crates/cfbk-display/src/gates.rs[fn local_pin_gate…}] (`local_pin_gate`).             *)
(***************************************************************************)

\* It spends the SAME persistent retry counter the wire path spends -- a correct
\* PIN refills it, a wrong one costs a try -- because
\* `spend_and_verify_local_pin` is `spend_and_verify_pin_at(EF_PIN, ..)`
\* (crates/cfbk-fido/src/clientpin.rs[fn spend_and_verify_local_pin…}]). What it deliberately does NOT
\* touch is the CTAP session: no ECDH regeneration, no RAM 3-strikes lock, no
\* journal (crates/cfbk-fido/src/clientpin.rs::spend_and_verify_local_pin[// hard block…// opens no faster]). So this is not a
\* PinAttempt: the pad neither consults `lock.soft` nor arms it, and the
\* persistent 8-try counter is the whole gate. A host-soft-locked device still
\* takes PIN entry at the pad, which is the documented recovery.
\* The budget test is the gate, and the model's own comment called it "the real
\* gate" while nothing could see it move: deleting it left the reachable space
\* BIT-IDENTICAL at 79 985 500 states. `spend_and_verify_pin_at` refuses at zero
\* before any compare and a correct PIN at zero must not refill
\* (crates/cfbk-fido/src/clientpin.rs::spend_and_verify_pin_at[return LocalPin::Blocked;…!= PIN_FILE_LEN]), which is the same shape
\* PinAttemptEnabled / PinAttemptPolicy carry for the wire path.
LocalPinGuard  == IF BugLocalPinIgnoresBudget THEN pin.set
                                              ELSE pin.set /\ pin.retries > 0
LocalPinPolicy == pin.set /\ pin.retries > 0
LocalPinEnabled == Idle /\ LocalPinGuard

\* E66. A clientPIN refused at the pad is changePIN's failed old-PIN check
\* performed locally, and over USB that check ends the host's outstanding
\* pinUvAuthToken (clientpin.rs::spend_and_verify_pin_hash[reset_pin_uv_auth_token]) -- so it must here too, or the panel is a
\* door the revocation rule does not cover. `ends_host_token`
\* (crates/cfbk-display/src/gates.rs::local_pin_gate[Secret…is_some_and]) is the Rust's own test and it is
\* deliberately narrow in two ways the model reproduces: the FIDO scope only (a
\* device-PIN failure has no clientPIN token to invalidate, because that branch
\* runs only where EF_PIN is absent, and EF_DEVICE_PIN is not modelled), and only
\* with budget left to spend, because a `Blocked` verdict reached at zero was
\* turned away before any compare -- which `LocalPinEnabled` already excludes.
\*
\* Modelled as taking effect at once. The hook is consumed by the next CBOR
\* dispatch (crates/cfbk-device/src/ctap.rs::handle_cbor[reset_token_on_local_pin_change], crates/cfbk-device/src/lib.rs::reset_token_on_local_pin_change[if hooks.borrow_mut().local_pin_changed()…fido_state]),
\* not inside gates.rs. Nothing can use the token in between: every command that
\* reads it is a CBOR command and the flag is spent before the dispatch runs.
LocalPinWrong ==
    /\ LocalPinEnabled
    /\ viol' = IF LocalPinPolicy THEN viol
                                 ELSE viol \cup {"NoAuthorizationBypass"}
    /\ pin'  = [pin EXCEPT !.retries = IF pin.retries > 0
                                         THEN pin.retries - 1 ELSE 0]
    /\ tok'  = IF BugLocalPinKeepsToken
                 THEN tok ELSE [live |-> FALSE, perms |-> {}, rp |-> NoRp]
    /\ plat' = [plat EXCEPT !.verifies = IF BugLocalPinKeepsToken
                                           THEN plat.verifies ELSE FALSE,
                            !.revoked = TRUE]
    /\ walk' = IF BugLocalPinKeepsToken THEN walk
                                        ELSE [open |-> FALSE, chan |-> NoChan]
    /\ UNCHANGED << gate, store, lock, pres, sys, op, snap, upSpent, ram >>

\* A correct PIN at the pad refills the persistent budget
\* (crates/cfbk-fido/src/clientpin.rs[fn spend_and_verify_local_pin…}]) and grants NOTHING host-visible:
\* no token, no `pcmr`, no CCID security status. It also leaves the RAM soft lock
\* armed, which fails closed -- the host stays blocked until a replug.
LocalPinOk ==
    /\ LocalPinEnabled
    /\ viol' = IF LocalPinPolicy THEN viol
                                 ELSE viol \cup {"NoAuthorizationBypass"}
    /\ pin' = [pin EXCEPT !.retries = MaxRetries]
    /\ UNCHANGED << gate, store, lock, tok, plat, pres, walk, sys, op, snap,
                    upSpent, ram >>

(***************************************************************************)
(* setPIN / changePIN -- multi-write, so a power cut has a position.        *)
(***************************************************************************)

\* clientpin.rs::set_pin[EF_PIN…}]: a PIN already set may only be replaced by changePIN,
\* which spends a retry and verifies the old one. setPIN carries no such check,
\* so this test IS the authorization -- and it needs a Policy like every other
\* gate here, not just an enabling conjunct. A step that is merely never ENABLED
\* over a live PIN cannot notice a build that stopped refusing: remove it and a
\* stranger sets their own PIN, mints a token and reads the credential directory,
\* which every invariant here stayed green over for 21 393 948 states.
SetPinGuard  == IF BugSetPinOverExisting THEN TRUE ELSE ~pin.set
SetPinPolicy == ~pin.set

SetPinStart ==
    /\ Idle
    /\ SetPinGuard
    /\ viol' = IF SetPinPolicy THEN viol
                               ELSE viol \cup {"NoAuthorizationBypass"}
    /\ op' = [kind |-> "setpin", t |-> Fido, rp |-> NoRp, step |-> 0]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, pres, walk, sys, snap,
                    upSpent, ram >>

\* THE ORDER IS THE REQUIREMENT, at both PIN flows (clientpin.rs::set_pin[// No PIN…let res] and
\* clientpin.rs::change_pin[// step 15 calls…let res], step 15 of 6.5.5.6). Revoke the persistent grant BEFORE the new
\* verifier lands, or a power cut between the two writes leaves the old holder
\* authorized against a PIN they no longer know -- and with the new PIN in place
\* FixPpuatRequiresPin's consumer check is satisfied too, so the one defence
\* downstream agrees. It was step sequencing and nothing else: swapping the two
\* writes left every invariant GREEN over 55 425 408 states.
PinVerifierLandsPolicy == ~gate.ppuat

SetPinClearPpuat ==
    /\ op.kind = "setpin"
    /\ op.step = (IF BugPinWriteBeforeRevoke THEN 1 ELSE 0)
    /\ gate' = IF BugSetPinKeepsPpuat
                 THEN [gate EXCEPT !.ppuatStale = TRUE]
                 ELSE [gate EXCEPT !.ppuat = FALSE, !.ppuatRec = FALSE,
                                   !.ppuatStale = FALSE]
    /\ op' = IF BugPinWriteBeforeRevoke THEN NoOp ELSE [op EXCEPT !.step = 1]
    /\ UNCHANGED << pin, store, lock, tok, plat, pres, walk, sys, snap,
                    upSpent, viol, ram >>

SetPinWrite ==
    /\ op.kind = "setpin"
    /\ op.step = (IF BugPinWriteBeforeRevoke THEN 0 ELSE 1)
    /\ viol' = IF PinVerifierLandsPolicy THEN viol
                                          ELSE viol \cup {"NoTokenAfterInvalidation"}
    /\ pin' = [set |-> TRUE, retries |-> MaxRetries, everSet |-> TRUE]
    /\ lock' = [lock EXCEPT !.soft = FALSE, !.mism = 0, !.policyMism = 0]
    \* AND IT DOES NOT CLEAR THE FORCED-CHANGE FLAG. `store_new_pin`
    \* (clientpin.rs::store_new_pin[fn store_new_pin…needs_power_cycle]) touches no EF_MINPINLEN byte and `set_pin` does not
    \* either, so a PIN established over a standing flag leaves it standing --
    \* changePIN is the only host way out. A first draft cleared it here.
    /\ op' = IF BugPinWriteBeforeRevoke THEN [op EXCEPT !.step = 1] ELSE NoOp
    /\ snap' = NoSnap
    /\ UNCHANGED << gate, store, tok, plat, pres, walk, sys, upSpent, ram >>

ChangePinStart == \* clientpin.rs::change_pin[// newPinEnc gate…// seed itself]: gates, then spend-and-verify.
    /\ PinAttempt(TRUE, TRUE)
    /\ op' = [kind |-> "chpin", t |-> Fido, rp |-> NoRp, step |-> 0]
    /\ UNCHANGED << gate, store, tok, plat, pres, walk, sys, snap, upSpent,
                    ram >>

\* clientpin.rs::change_pin[// power cut…let res], step 15 of 6.5.5.6: revoke the persistent grant BEFORE
\* the new verifier lands, or a power cut leaves the old holder authorized
\* against a PIN they no longer know.
ChangePinClearPpuat ==
    /\ op.kind = "chpin"
    /\ op.step = (IF BugPinWriteBeforeRevoke THEN 1 ELSE 0)
    /\ gate' = IF BugChangePinKeepsPpuat
                 THEN [gate EXCEPT !.ppuatStale = TRUE]
                 ELSE [gate EXCEPT !.ppuat = FALSE, !.ppuatRec = FALSE,
                                   !.ppuatStale = FALSE]
    /\ op' = [op EXCEPT !.step = IF BugPinWriteBeforeRevoke THEN 2 ELSE 1]
    /\ UNCHANGED << pin, store, lock, tok, plat, pres, walk, sys, snap,
                    upSpent, viol, ram >>

ChangePinWrite == \* clientpin.rs::change_pin[let res] store_new_pin
    /\ op.kind = "chpin"
    /\ op.step = (IF BugPinWriteBeforeRevoke THEN 0 ELSE 1)
    /\ viol' = IF PinVerifierLandsPolicy THEN viol
                                          ELSE viol \cup {"NoTokenAfterInvalidation"}
    /\ pin' = [pin EXCEPT !.retries = MaxRetries, !.everSet = TRUE]
    /\ lock' = [lock EXCEPT !.soft = FALSE, !.mism = 0, !.policyMism = 0]
    \* clientpin.rs::change_pin[clear_force_change(ctx.fs)?;] -- and clientpin.rs::change_pin[if force_change_pending(ctx)…}] refuses the CURRENT PIN under
    \* a pending change, so the flag can only be cleared by a value that differs.
    \* That refusal is not modelled: the module has no PIN value to compare.
    /\ gate' = [gate EXCEPT !.forceChange = FALSE]
    /\ op' = [op EXCEPT !.step = IF BugPinWriteBeforeRevoke THEN 1 ELSE 2]
    /\ snap' = NoSnap
    /\ UNCHANGED << store, tok, plat, pres, walk, sys, upSpent, ram >>

\* clientpin.rs::change_pin[ctx.state.reset_pin_uv_auth_token] resetPinUvAuthToken -- RAM only, and it must end every
\* session credential the old PIN authorized (state.rs::reset_pin_uv_auth_token[// random token…}]).
ChangePinRotateToken ==
    /\ op.kind = "chpin" /\ op.step = 2
    /\ tok'  = IF BugTokenSurvivesPinChange
                 THEN tok
                 ELSE [live |-> FALSE, perms |-> {}, rp |-> NoRp]
    /\ plat' = [plat EXCEPT !.verifies = IF BugTokenSurvivesPinChange
                                           THEN plat.verifies ELSE FALSE,
                            !.revoked = TRUE]
    /\ walk' = IF BugTokenSurvivesPinChange THEN walk
                                            ELSE [open |-> FALSE, chan |-> NoChan]
    /\ op' = NoOp
    /\ UNCHANGED << pin, gate, store, lock, pres, sys, snap, upSpent, viol,
                    ram >>

\* stopUsingPinUvAuthToken (state.rs::stop_using_token[// state, permissions…}]) / expire_stale_token (state.rs::expire_stale_token[// usage timer…}]).
\* The bytes stay put; in_use = FALSE and zero permissions make every
\* downstream check fail closed. Modelled as always enabled -- an
\* over-approximation of the 30 s / 600 s timers.
StopUsingToken ==
    /\ Idle
    /\ tok.live
    /\ tok'  = IF BugStopUsingKeepsPerms
                 THEN [tok EXCEPT !.live = FALSE]
                 ELSE [live |-> FALSE, perms |-> {}, rp |-> NoRp]
    /\ plat' = [plat EXCEPT !.revoked = TRUE]
    /\ walk' = [open |-> FALSE, chan |-> NoChan]
    /\ UNCHANGED << pin, gate, store, lock, pres, sys, op, snap, upSpent,
                    viol, ram >>

(***************************************************************************)
(* makeCredential / getAssertion.                                          *)
(***************************************************************************)

\* makecredential.rs::enforce_pin[Some(param) => {…PinAuthInvalid); }]. Needs PERM_MC and a touch.
RegisterStart(r, t) ==
    /\ Idle
    /\ ButtonFreeGuard
    \* Every credential box is derived from the seed, so a registration without
    \* one cannot complete either. It was only ever AssertStart's conjunct, which
    \* let `store.cred` -- "the records that still open" -- hold a record with no
    \* seed to open it once ResetAborts could strand a seedless running device.
    /\ SeedReachable
    /\ ~(gate.alwaysUv /\ ~pin.set)          \* alwaysUv with no PIN fails closed
    \* The carve-out at `rk = TRUE`, where 6.1.2 step 10 does NOT apply: the
    \* disjunct is a strict subset of `OpGuard`'s own `~UvRequired` arm and so
    \* buys the shipped tree no state at all. It exists to be MUTATED --
    \* BugUvNotRqdIgnoresRk drops the `disc` conjunct and a discoverable
    \* registration is then served with a PIN set and no token, which is the
    \* defect deleting makecredential.rs::enforce_pin[if pin_set && req.rk…}] makes.
    /\ (OpGuard("mc", r) \/ McTokenlessGuard(TRUE))
    /\ viol' = (IF OpPolicy("mc", r) \/ McTokenlessPolicy(TRUE)
                  THEN viol ELSE viol \cup TokenBypass)
         \cup (IF ButtonFreePolicy THEN {} ELSE {"NoAuthorizationBypass"})
    /\ pres' = OpenWaitFor(t)
    /\ op' = [kind |-> "register", t |-> t, rp |-> r, step |-> 0]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, snap,
                    upSpent, ram >>

\* THE TOUCH IS AN AUTHORIZATION, and on a key with no PIN and no alwaysUv it is
\* the only one -- so it needs a Policy like every other gate here, not just an
\* enabling conjunct. A step that is merely never ENABLED without a confirm
\* cannot notice a build that stopped requiring one: the review removed the
\* presence gate from makeCredential AND getAssertion at once and every invariant
\* stayed green over 9 658 460 states.
TouchGuard  == IF BugNoTouchRequired THEN pres.granted # "none"
                                     ELSE pres.granted = "confirm"
TouchPolicy == pres.granted = "confirm"

RegisterTouched ==
    /\ op.kind = "register" /\ op.step = 0
    /\ TouchGuard
    /\ viol' = IF TouchPolicy THEN viol
                              ELSE viol \cup {"NoAuthorizationBypass"}
    /\ tok' = BoundConsumedTok(op.rp)
    /\ upSpent' = TRUE
    /\ op' = [op EXCEPT !.step = 1]
    /\ UNCHANGED << pin, gate, store, lock, plat, pres, walk, sys, snap, ram >>

RegisterRefused ==
    /\ op.kind = "register" /\ op.step = 0
    /\ pres.granted \in {"cancel", "timeout"}
    /\ pres' = ClosedWait(pres)
    /\ op' = NoOp
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, snap,
                    upSpent, viol, ram >>

\* credential.rs::credential_store[let total…Ok(()) }]. Order so that any truncation leaves an RP entry
\* without a credential -- rolled back best-effort, never reclaimed -- never a
\* without an RP entry, which enumerateRPs and the display can neither list
\* nor delete while getAssertion authenticates with it happily (audit run-35).
RegisterWriteA ==
    /\ op.kind = "register" /\ op.step = 1
    /\ store' = IF BugCredBeforeRp
                  THEN [store EXCEPT !.cred = store.cred \cup {op.rp}]
                  ELSE [store EXCEPT !.rpent = store.rpent \cup {op.rp}]
    /\ op' = [op EXCEPT !.step = 2]
    /\ UNCHANGED << pin, gate, lock, tok, plat, pres, walk, sys, snap,
                    upSpent, viol, ram >>

RegisterWriteB ==
    /\ op.kind = "register" /\ op.step = 2
    /\ store' = IF BugCredBeforeRp
                  THEN [store EXCEPT !.rpent = store.rpent \cup {op.rp}]
                  ELSE [store EXCEPT !.cred = store.cred \cup {op.rp}]
    /\ pres' = ClosedWait(pres)
    /\ op' = NoOp
    /\ UNCHANGED << pin, gate, lock, tok, plat, walk, sys, snap, upSpent,
                    viol, ram >>

\* THE NON-DISCOVERABLE REGISTRATION, and the reason it is not `RegisterStart`
\* with a flag: it writes NOTHING. makecredential.rs::make_credential_inner[if req.rk && let Err(err) = credential_store] stores only under
\* `req.rk`, and makecredential.rs::make_credential_inner[// resident record. A non-discoverable…// an absent input] says why -- "a non-discoverable
\* credential keeps no on-device state at all". So there is no `rp` to carry
\* either: `store` is exactly what it observes per relying party, and a
\* credential the device does not record is one it cannot tell apart from
\* another RP's. `rp |-> NoRp` is that fact, not a reduction for the state count.
\*
\* This is the widening TraceSecurity's R4c argued for. Until it, `Next` never
\* explored the carve-out -- `OpGuard("mc", r)` is TRUE only where no PIN is
\* set, so the exhaustive model met a token-less registration only on a
\* PIN-less key, and the one region a defect in 6.1.2 step 10 could live in was
\* reachable on the device and not in the model.
RegisterNdStart(t) ==
    /\ Idle
    /\ ButtonFreeGuard
    /\ SeedReachable                         \* the box derives from the seed too
    /\ McTokenlessGuard(FALSE)
    /\ viol' = (IF McTokenlessPolicy(FALSE) THEN viol ELSE viol \cup TokenBypass)
         \cup (IF ButtonFreePolicy THEN {} ELSE {"NoAuthorizationBypass"})
    /\ pres' = OpenWaitFor(t)
    /\ op' = [kind |-> "register-nd", t |-> t, rp |-> NoRp, step |-> 0]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, snap,
                    upSpent, ram >>

\* One step and not two, because there is no write to order after the touch --
\* the response is all that follows it. `tok` is UNCHANGED rather than
\* `ConsumedTok`: the guard admits only `~tok.live`, where state.rs::consume_after_user_presence[if self.paut.in_use] makes
\* `consume_after_user_presence` a no-op, so the two are the same function here
\* and the equality is what lets tier A read this as a `Noop`.
RegisterNdTouched ==
    /\ op.kind = "register-nd" /\ op.step = 0
    /\ TouchGuard
    /\ viol' = IF TouchPolicy THEN viol
                              ELSE viol \cup {"NoAuthorizationBypass"}
    /\ upSpent' = TRUE
    /\ pres' = ClosedWait(pres)
    /\ op' = NoOp
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, snap, ram >>

RegisterNdRefused ==
    /\ op.kind = "register-nd" /\ op.step = 0
    /\ pres.granted \in {"cancel", "timeout"}
    /\ pres' = ClosedWait(pres)
    /\ op' = NoOp
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, snap,
                    upSpent, viol, ram >>

\* getassertion.rs::enforce_pin[Some(param) => {…PinAuthInvalid); }]. Needs PERM_GA, the rpId binding, and a touch.
AssertStart(r, t) ==
    /\ Idle
    /\ ButtonFreeGuard
    /\ r \in store.cred
    /\ SeedReachable                         \* a credential without the seed is dead
    /\ ~(gate.alwaysUv /\ ~pin.set)
    /\ OpGuard("ga", r)
    /\ viol' = (IF OpPolicy("ga", r) THEN viol ELSE viol \cup TokenBypass)
         \cup (IF ButtonFreePolicy THEN {} ELSE {"NoAuthorizationBypass"})
    /\ pres' = OpenWaitFor(t)
    /\ op' = [kind |-> "assert", t |-> t, rp |-> r, step |-> 0]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, snap,
                    upSpent, ram >>

AssertFinish ==
    /\ op.kind = "assert"
    /\ IF BugAssertWedgesOnTimeout THEN pres.granted = "confirm"
                                   ELSE pres.granted # "none"
    \* `issued` is whether the assertion is actually served, which is what the
    \* touch gates; the other outcomes only end the operation.
    /\ LET issued == BugNoTouchRequired \/ pres.granted = "confirm" IN
         /\ viol' = IF issued /\ ~TouchPolicy
                      THEN viol \cup {"NoAuthorizationBypass"} ELSE viol
         /\ tok' = IF issued THEN BoundConsumedTok(op.rp) ELSE tok
         /\ upSpent' = IF issued THEN TRUE ELSE upSpent
    /\ pres' = ClosedWait(pres)
    /\ op' = NoOp
    /\ UNCHANGED << pin, gate, store, lock, plat, walk, sys, snap, ram >>

(***************************************************************************)
(* authenticatorConfig -- no touch of its own. config.rs::authenticator_config[PERM_ACFG].              *)
(***************************************************************************)

\* The requirement GHSA-wqjm-653g-hgw3 states: an acfg operation may not be
\* authorized by a token whose user-presence test some other command already
\* spent.
\* config.rs::authenticator_config[verify_token…PERM_ACFG == 0 {] tests the MAC and PERM_ACFG and NOTHING else -- no `in_use`,
\* and no rpId binding either. The shared TokenGuardBare carries the binding
\* because credentialManagement's check_rp_binding does; here it is a guard the
\* Rust does not have, and it was inert only because it stood in the policy too.
ConfigGuard  == plat.held /\ plat.verifies /\ "acfg" \in tok.perms
ConfigPolicy == plat.held /\ ~plat.revoked /\ tok.live /\ "acfg" \in tok.perms
                /\ ~upSpent

\* No `pin.set` conjunct: config.rs::authenticator_config[verify_token…PERM_ACFG == 0 {] tests the MAC and PERM_ACFG and
\* nothing else. It carried one until the review measured it inert (a live token
\* implies a PIN was set on every reachable path) -- inert or not, a model whose
\* selling point is that its guards are what the Rust tests may not carry a
\* guard the Rust does not have.
ConfigOp ==
    /\ Idle
    /\ ConfigGuard
    /\ viol' = IF ConfigPolicy THEN viol ELSE viol \cup TokenBypass
    \* TWO authenticatorConfig subcommands over one gate: toggleAlwaysUv, and
    \* setMinPINLength's forced-change byte, which config.rs::set_min_pin_length[if force_change && !pin_set] refuses unless a
    \* PIN exists. A choice inside the action rather than a second action, so the
    \* refinement's one `UseAcfg`/`Authorized` clause keeps covering both.
    /\ \/ /\ gate' = [gate EXCEPT !.alwaysUv = ~gate.alwaysUv]
          /\ UNCHANGED << tok, plat, walk >>
       \* config.rs::set_min_pin_length[if force…}]: the forced-change branch calls
       \* reset_pin_uv_auth_token AND clear_ppuat, so it ENDS the session token,
       \* the credMgmt cursor and the persistent grant before refusing to issue
       \* anything new. Modelled as the two sibling PIN sites already are -- the
       \* module carried BugSetPinKeepsPpuat and BugChangePinKeepsPpuat and had
       \* nothing at all for the third. Found by review over `UNCHANGED tok`.
       \/ /\ ForceChangeModelled
          /\ pin.set /\ ~gate.forceChange
          /\ gate' = [gate EXCEPT !.forceChange = TRUE, !.ppuat = FALSE,
                                   !.ppuatRec = FALSE, !.ppuatStale = FALSE]
          /\ tok'  = [live |-> FALSE, perms |-> {}, rp |-> NoRp]
          /\ plat' = [plat EXCEPT !.verifies = FALSE, !.revoked = TRUE]
          /\ walk' = [open |-> FALSE, chan |-> NoChan]
    /\ snap' = NoSnap
    /\ UNCHANGED << pin, store, lock, pres, sys, op, upSpent, ram >>

(***************************************************************************)
(* Vendor BACKUP_FINALIZE -- vendor.rs::backup_finalize[// no MSE…map_err], and its on-device twin      *)
(* mark_backup_sealed (vendor.rs::mark_backup_sealed[// EF_BACKUP_SEALED…fs.put]).                                  *)
(***************************************************************************)

\* Writing EF_BACKUP_SEALED closes the one-time seed-export window: after it,
\* BACKUP_EXPORT refuses (vendor.rs::backup_export[if try_backup_sealed(ctx.fs)]) and the display's recovery-phrase
\* reveal is gone, until a reset reopens the window. Modelled UNGATED -- the
\* real one carries the PIN half and a deliberate hold -- which widens only the
\* states the marker can be SET in, never the states it can be LOST in, and it
\* is the loss that the invariant is about.
BackupFinalize ==
    /\ Idle
    /\ ~gate.backupSealed
    /\ gate' = [gate EXCEPT !.backupSealed = TRUE]
    /\ UNCHANGED << pin, store, lock, tok, plat, pres, walk, sys, op, snap,
                    upSpent, viol, ram >>

\* Vendor UNLOCK (vendor.rs::unlock[fn unlock…InvalidParameter]): the host presents the 32-byte lock key over
\* the MSE channel, the wrapped seed on flash decrypts, and `state.keydev_dec`
\* holds it until power-off. No PIN and no touch -- knowing the lock key IS the
\* authorization -- so this is not modelled as a gate, only as the one door
\* through which a second copy of the seed comes into existence.
\*
\* WIDER than the firmware in two directions, both sound: the model has no device
\* lock, so it does not require the seed to be stored WRAPPED (only a locked
\* device has an EF_KEY_DEV_ENC to open), and it omits AUT_DISABLE
\* (config.rs::aut_disable[delete_key…ctx.state.clear_keydev_dec();]), which only ever CLEARS the copy.
DeviceUnlock ==
    /\ Idle
    /\ store.seed
    /\ ~ram
    /\ ram' = TRUE
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, pres, walk, sys, op,
                    snap, upSpent, viol >>

(***************************************************************************)
(* credentialManagement -- the enumerate walk, its channel, and the        *)
(* persistent grant. credmgmt.rs[if authorized_by_ppuat…PinAuthInvalid), }], credmgmt.rs::enumerate_rps[if begin { ctx.state.cm.channel…NotAllowed); }] and state.rs[// leg of the RP…self.channel == channel && self.cred_counter <= self.cred_total].    *)
(***************************************************************************)

\* credmgmt.rs::authorized_by_ppuat[// Whether the MAC…load_ppuat]: the persistent token grants pcmr while EF_PIN exists.
\* It carries no rpId binding and no usage timer. A stale record can authorize again --
\* which is exactly why every path that invalidates it must delete the record.
PpuatGuard  == IF FixPpuatRequiresPin THEN gate.ppuat /\ pin.set ELSE gate.ppuat

CmBeginViaToken(ch, r) ==
    /\ Idle
    /\ TokenGuardBare("cm", r)
    /\ viol' = IF TokenPolicy("cm", r) THEN viol ELSE viol \cup TokenBypass
    /\ walk' = [open |-> TRUE, chan |-> ch]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, pres, sys, op, snap,
                    upSpent, ram >>

\* A persistent grant that outlived what authorized it is NoTokenAfterInvalidation;
\* one that reads the credential directory on a key whose PIN record is gone is
\* NoAccessibleSecretWithoutGate. A torn reset produces both at once, which is
\* the honest reading -- it is one state wearing two names.
CmBeginViaPpuat(ch) ==
    /\ Idle
    /\ PpuatGuard
    \* Deliberately NOT recording the PIN-less case under NoAuthorizationBypass
    \* too: the grant presented is a valid one that nothing invalidated, and the
    \* proposed fix refuses it at the guard rather than stopping the record from
    \* being stranded. What is missing is the GATE, which is the other name.
    /\ viol' = viol
         \cup (IF gate.ppuatStale
                 THEN {"NoAuthorizationBypass", "NoTokenAfterInvalidation"}
                 ELSE {})
         \cup (IF pin.set THEN {} ELSE {"NoAccessibleSecretWithoutGate"})
    /\ walk' = [open |-> TRUE, chan |-> ch]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, pres, sys, op, snap,
                    upSpent, ram >>

\* state.rs[// leg of the RP…self.channel == channel && self.cred_counter <= self.cred_total] may_walk_rps: a *Next* carries no pinUvAuthParam of its own
\* (6.8 exempts it) -- the (channel, counter) pair IS the authorization check.
CmNextGuard(ch)  == IF BugCmWalkIgnoresChannel THEN walk.open
                                               ELSE walk.open /\ walk.chan = ch
CmNextPolicy(ch) == walk.open /\ walk.chan = ch

CmNext(ch) ==
    /\ Idle
    /\ CmNextGuard(ch)
    /\ viol' = IF CmNextPolicy(ch) THEN viol
                                   ELSE viol \cup {"NoAuthorizationBypass"}
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, pres, walk, sys, op,
                    snap, upSpent, ram >>

\* 0x06 deleteCredential (credmgmt.rs[// Locate the resident…NotAllowed)?; }]). It calls verify_cm_token
\* DIRECTLY rather than going through authorize_cm, so the persistent grant
\* authorizes no writes -- which is why CmBeginViaPpuat has no delete twin.
DeleteCredStart(r) ==
    /\ Idle
    /\ r \in store.cred
    /\ TokenGuardBare("cm", r)
    /\ viol' = IF TokenPolicy("cm", r) THEN viol ELSE viol \cup TokenBypass
    /\ op' = [kind |-> "delcred", t |-> Fido, rp |-> r, step |-> 0]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, pres, walk, sys, snap,
                    upSpent, ram >>

\* Two flash writes, so a cut has a position: `delete_credential` drops the
\* EF_CRED record first (credmgmt.rs::delete_credential[ctx.fs .delete…map_err]) and `decrement_rp` deletes the
\* EF_RP entry only once its count reaches zero (:827-829). That order leaves a
\* torn delete showing an RP entry with no credential -- invisible but harmless.
\* Reversed, it strands exactly the credential finding 1 strands.
DeleteCredWriteA ==
    /\ op.kind = "delcred" /\ op.step = 0
    /\ IF BugDeleteRpBeforeCred
         THEN /\ store' = [store EXCEPT !.rpent = store.rpent \ {op.rp}]
              /\ UNCHANGED snap
         ELSE /\ store' = [store EXCEPT !.cred = store.cred \ {op.rp}]
              \* a deleted credential no longer survives an earlier reset either
              /\ snap' = [snap EXCEPT !.surv = snap.surv \ {op.rp}]
    /\ op' = [op EXCEPT !.step = 1]
    /\ UNCHANGED << pin, gate, lock, tok, plat, pres, walk, sys, upSpent,
                    viol, ram >>

DeleteCredWriteB ==
    /\ op.kind = "delcred" /\ op.step = 1
    /\ IF BugDeleteRpBeforeCred
         THEN /\ store' = [store EXCEPT !.cred = store.cred \ {op.rp}]
              /\ snap' = [snap EXCEPT !.surv = snap.surv \ {op.rp}]
         ELSE /\ store' = [store EXCEPT !.rpent = store.rpent \ {op.rp}]
              /\ UNCHANGED snap
    /\ op' = NoOp
    /\ UNCHANGED << pin, gate, lock, tok, plat, pres, walk, sys, upSpent,
                    viol, ram >>

(***************************************************************************)
(* authenticatorReset -- reset.rs[fn reset…refused) }]. Two phases, each a batch of        *)
(* force_delete calls; `for_each_key` yields in FLASH-RING order, so the    *)
(* order WITHIN a phase is not controlled and is modelled as arbitrary.     *)
(***************************************************************************)

\* reset.rs::in_reset_window[// RESET_WINDOW_MS…now_ms]. A warm boot CLOSES the window rather than opening one:
\* sys_reset is host-requestable ungated, so a window the host can restart at
\* will is no window at all. Modelled on a button build, where
\* presence.shows_confirm() is FALSE and the window therefore applies.
InResetWindowGuard ==
    IF BugWarmResetReopensWindow
      THEN sys.clock <= ResetWindow
      ELSE ~sys.warmBoot /\ sys.clock <= ResetWindow

InResetWindowPolicy == ~sys.warmBoot /\ sys.clock <= ResetWindow

ResetStart ==
    /\ Idle
    /\ ButtonFreeGuard
    /\ InResetWindowGuard
    /\ viol' = IF InResetWindowPolicy /\ ButtonFreePolicy
                 THEN viol
                 ELSE viol \cup {"NoAuthorizationBypass"}
    /\ pres' = OpenWaitFor(Fido)
    /\ op' = [kind |-> "reset", t |-> Fido, rp |-> NoRp, step |-> 0]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, snap,
                    upSpent, ram >>

ResetRefused ==
    /\ op.kind = "reset" /\ op.step = 0
    /\ pres.granted \in {"cancel", "timeout"}
    /\ pres' = ClosedWait(pres)
    /\ op' = NoOp
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, snap,
                    upSpent, viol, ram >>

\* The touch is in (reset.rs::reset[match ctx .presence…}]); the wipe begins. Snapshot what the
\* surviving state was gated by, so ResetNeverWeakensSurvivingState is a
\* relational claim rather than a restatement of the post state.
\*
\* THE LIVE SESSION GOES FIRST, ahead of every flash write (reset.rs::wipe[// load_keydev…ctx.state.reset();]). That
\* is not tidiness: with the flash seed deleted first, a sweep that then FAILS
\* leaves the rest of the power cycle running on `state.keydev_dec` -- the seed
\* nothing stores any more -- and BACKUP_EXPORT reads through `Ctx::load_keydev`
\* like everything else. BugStateResetAfterWipe is that ordering taken back out.
ResetConfirmed ==
    /\ op.kind = "reset" /\ op.step = 0
    \* The SAME Guard/Policy pair mc and ga carry, and for the same reason: the
    \* wipe's touch was an enabling conjunct here long after that lesson landed,
    \* so removing the presence gate from authenticatorReset left every invariant
    \* green over 17 911 536 states -- a factory reset served with no touch at
    \* all, inside a window a replug opens.
    /\ TouchGuard
    /\ viol' = IF TouchPolicy THEN viol
                              ELSE viol \cup {"NoAuthorizationBypass"}
    /\ ram' = IF BugStateResetAfterWipe THEN ram ELSE FALSE
    \* A previous attempt may have aborted with the flash record already gone, so
    \* dropping the RAM copy here can be the moment the last one dies.
    /\ store' = KeepOpen(store, store.seed \/ ram')
    /\ snap' = [seen |-> TRUE, pin |-> pin.set, auv |-> gate.alwaysUv,
                surv |-> store'.cred, seed |-> store.seed \/ ram',
                sealed |-> gate.backupSealed]
    \* Deliberately NOT marking the persistent grant stale here. A reset that is
    \* torn did not happen: the PIN that bought the grant may still stand, and
    \* the user retries. The grant becomes illegitimate when the PIN record it
    \* was bought with is gone -- which CmBeginViaPpuat's own recorder tests.
    /\ op' = [op EXCEPT !.step = IF BugResetGatesFirst THEN 2 ELSE 1]
    \* `ctx.state.reset()` in full, not only its `keydev_dec` half: the session
    \* token, the platform's copy of it and the enumerate cursor die here too
    \* (state.rs[mismatches: self.new_pin_mismatches,…self.regenerate(rng);]). Modelling only the seed left a live token outliving
    \* the deletion of EF_PIN once ResetAborts could strand one, which is
    \* 2 152 364 states the firmware cannot be in -- and it refuted ConfigGuard's
    \* own justification, that a live token implies a PIN was set. The clientPIN
    \* soft lock is NOT cleared here, and that is the one narrowing: `lock`
    \* carries a policy ghost (`policyMism`) the firmware has no field for, so
    \* whether a reset that then aborts may launder the RAM lock is a question
    \* this model states rather than answers.
    /\ tok'  = IF BugStateResetAfterWipe THEN tok
                                         ELSE [live |-> FALSE, perms |-> {},
                                               rp |-> NoRp]
    /\ plat' = IF BugStateResetAfterWipe THEN plat
                                         ELSE [held |-> FALSE,
                                               verifies |-> FALSE,
                                               revoked |-> TRUE]
    /\ walk' = IF BugStateResetAfterWipe THEN walk
                                         ELSE [open |-> FALSE, chan |-> NoChan]
    /\ upSpent' = IF BugStateResetAfterWipe THEN upSpent ELSE FALSE
    /\ UNCHANGED << pin, gate, lock, pres, sys >>

\* Which phase EF_BACKUP_SEALED belongs to is the audit run-36 class fix itself
\* (reset.rs[// gate of the same shape…EF_BACKUP_SEALED )]): it is in the GATE set, so the marker outlives the seed it
\* protects. BugBackupSealedNotAGate moves it back into phase 1, where it sat.
SealedIsAGate == ~BugBackupSealedNotAGate /\ gate.backupSealed
SealedIsASecret == BugBackupSealedNotAGate /\ gate.backupSealed

\* EF_PAUTHTOKEN is a SECRET, not a gate (eab4b5c). `is_fido_gate_fid`'s own rule
\* is "records whose ABSENCE is permissive", and a grant is a permission, so its
\* absence is restrictive -- it was the one member that never met the rule, and
\* it sat there from cd87e8c until E82 read the predicate rather than the order.
\* BugPpuatIsAGate is that tree. It matters because phase 2 cannot start until
\* phase 1 is EMPTY, so with the grant in phase 1 the torn state is unreachable
\* rather than merely refused at the consumer -- which is what the structural
\* clause on NoAccessibleSecretWithoutGate can now say.
PpuatIsAGate   == BugPpuatIsAGate /\ gate.ppuatRec
PpuatIsASecret == ~BugPpuatIsAGate /\ gate.ppuatRec

SecretsLive == store.seed \/ store.cred # {} \/ store.rpent # {} \/ SealedIsASecret
               \/ PpuatIsASecret
\* `gate.alwaysUv # AlwaysUvShipped` and not `gate.alwaysUv`, because EF_ALWAYS_UV
\* exists only as an OVERRIDE of the compiled default (config.rs: toggleAlwaysUv
\* writes [1]/[0]) -- there is a record for the sweep to delete exactly when the
\* two differ. Identical where the build does not ship it, which is every
\* configuration but AlwaysUv.cfg.
GatesLive   == pin.set \/ gate.alwaysUv # AlwaysUvShipped \/ gate.forceChange
                       \/ PpuatIsAGate \/ SealedIsAGate

\* reset.rs::wipe[// seed leads…}] -- the seed goes in its own force_delete AHEAD of the batch, so
\* nothing the sweep leaves behind still opens. Modelled as an ordering rule over
\* the same phase rather than a fourth step: the tear between the touch and the
\* seed delete leaves the store untouched, which is a state the model already has.
SeedLeadsTheWipe == ~BugSeedDoesNotLead

\* Phase 1, reset.rs::wipe[is_fido_fid] -- every live FIDO-owned fid that is NOT a gate. One
\* force_delete per step, in an order the flash ring picks.
ResetSweepSecrets ==
    /\ op.kind = "reset" /\ op.step = 1
    /\ IF SecretsLive
         THEN /\ \/ /\ store.seed
                    \* Every box the applet holds hangs off this record, so its
                    \* deletion is what makes the rest unopenable -- the wipe's
                    \* whole claim, and now its first write. UNLESS a RAM copy
                    \* stands: then this write ends nothing, and the per-record
                    \* deletes below are what empties the store. That is E110.
                    /\ store' = KeepOpen([store EXCEPT !.seed = FALSE], ram)
                    \* the owner's seed is gone, and with it every credential
                    \* that could have survived the reset
                    /\ snap' = KeepSurv(snap, ram)
                    /\ UNCHANGED gate
                 \/ \E r \in store.cred :
                       \* Once the flash record has gone the batch still has to
                       \* run: with the seed leading, it has nothing left to
                       \* delete -- with a RAM copy live, it has everything.
                       /\ (SeedLeadsTheWipe => ~store.seed)
                       /\ store' = [store EXCEPT !.cred = store.cred \ {r}]
                       \* this credential no longer survives the reset
                       /\ snap' = [snap EXCEPT !.surv = snap.surv \ {r}]
                       /\ UNCHANGED gate
                 \/ /\ (SeedLeadsTheWipe => ~store.seed)
                    /\ \E r \in store.rpent :
                         store' = [store EXCEPT !.rpent = store.rpent \ {r}]
                    /\ FixSweepDropsCredsBeforeRpEntries => store.cred = {}
                    /\ UNCHANGED << gate, snap >>
                 \/ /\ SealedIsASecret
                    /\ SeedLeadsTheWipe => ~store.seed
                    /\ gate' = [gate EXCEPT !.backupSealed = FALSE]
                    /\ UNCHANGED << store, snap >>
                 \/ /\ PpuatIsASecret
                    /\ SeedLeadsTheWipe => ~store.seed
                    /\ gate' = [gate EXCEPT !.ppuat = FALSE, !.ppuatRec = FALSE,
                                            !.ppuatStale = FALSE]
                    /\ UNCHANGED << store, snap >>
              /\ UNCHANGED op
         ELSE /\ op' = [op EXCEPT !.step = IF BugResetGatesFirst THEN 3 ELSE 2]
              /\ UNCHANGED << store, snap, gate >>
    /\ UNCHANGED << pin, lock, tok, plat, pres, walk, sys, upSpent, viol,
                    ram >>

\* `everSet` is the ghost obligation "a PIN record must gate the secrets this
\* device holds". Deleting EF_PIN discharges it only when the secrets phase has
\* already emptied the store -- delete it with a secret still live and the
\* obligation stands, which is the whole defect BugResetGatesFirst rebuilds.
\* Without this a torn reset left `everSet` set for the device's LIFETIME and
\* the invariant blamed credentials the owner created afterwards, on a key whose
\* PIN they had themselves asked to erase.
PinRecordDeleted == [pin EXCEPT !.set = FALSE, !.everSet = SecretsLive]

\* Phase 2, reset.rs::wipe[sweep(ctx, is_fido_gate_fid)?;] -- the records that GATE the applet rather than being
\* the secret. Same arbitrary intra-phase order.
ResetSweepGates ==
    /\ op.kind = "reset" /\ op.step = 2
    /\ IF GatesLive
         THEN /\ \/ (pin.set /\ pin' = PinRecordDeleted
                              /\ UNCHANGED gate)
                 \/ (gate.alwaysUv # AlwaysUvShipped
                       /\ gate' = [gate EXCEPT !.alwaysUv = AlwaysUvShipped]
                       /\ UNCHANGED pin)
                 \/ (PpuatIsAGate /\ gate' = [gate EXCEPT !.ppuat = FALSE,
                                                         !.ppuatRec = FALSE,
                                                         !.ppuatStale = FALSE]
                                  /\ UNCHANGED pin)
                 \/ (SealedIsAGate /\ gate' = [gate EXCEPT !.backupSealed = FALSE]
                                    /\ UNCHANGED pin)
                 \* reset.rs::is_fido_gate_record[EF_PIN] puts EF_MINPINLEN in this phase, and :244-250
                 \* says out loud that the list is five records and the clauses
                 \* are three. This disjunct buys the PHASE ORDER for the fourth;
                 \* no clause names it, so a torn reset that drops it early is
                 \* still unobserved -- `snap` has no field for it.
                 \/ (gate.forceChange /\ gate' = [gate EXCEPT !.forceChange = FALSE]
                                      /\ UNCHANGED pin)
              /\ UNCHANGED op
         ELSE /\ op' = [op EXCEPT !.step = IF BugResetGatesFirst THEN 1 ELSE 3]
              /\ UNCHANGED << pin, gate >>
    /\ UNCHANGED << store, lock, tok, plat, pres, walk, sys, snap, upSpent,
                    viol, ram >>

\* reset.rs::reset[ensure_seed]: ensure_seed. The session already died at reset.rs::wipe[ctx.state.reset();], ahead of the
\* flash, so `ram` is only still standing here on the BugStateResetAfterWipe tree.
\* The wipe deleted the grant record, so the mint here ROTATES it: a new record that
\* nobody holds.
ResetFinish ==
    /\ op.kind = "reset" /\ op.step = 3
    /\ ram'   = FALSE
    /\ store' = [store EXCEPT !.seed = TRUE]
    /\ gate'  = [gate EXCEPT !.ppuatRec = TRUE]
    /\ tok'   = [live |-> FALSE, perms |-> {}, rp |-> NoRp]
    /\ plat'  = [held |-> FALSE, verifies |-> FALSE, revoked |-> TRUE]
    /\ lock'  = [soft |-> FALSE, mism |-> 0, policyMism |-> 0]
    /\ walk'  = [open |-> FALSE, chan |-> NoChan]
    /\ pres'  = ClosedWait(pres)
    /\ pin'   = [pin EXCEPT !.retries = MaxRetries, !.everSet = FALSE]
    /\ op' = NoOp
    /\ upSpent' = FALSE
    \* The reset ran to completion: nothing survived it, so the relational
    \* claim is discharged and must not follow the device into its next life.
    /\ snap' = NoSnap
    /\ UNCHANGED << sys, viol >>

\* Any `?` in reset.rs::reset[let unproven = wiped?;…ctx.dev], reset.rs::wipe[FIDO_SEED_FIDS…sweep(ctx, is_fido_gate_fid)?;] -- a force_delete that errors, a truncated
\* `for_each_key` (reset.rs::sweep[return if complete {…CtapError::Other) };]), the RESET_MAX_DELETES backstop, a failed
\* ensure_seed. The command answers with an error and THE DEVICE KEEPS RUNNING:
\* no boot, no ensure_seed, RAM intact. That is the transition the model did not
\* have, and without it the RAM copy above is unobservable -- every other tear
\* here goes through PowerCut / WarmReset, which clear RAM on the way past.
ResetAborts ==
    /\ op.kind = "reset" /\ op.step \in {1, 2, 3}
    /\ pres' = ClosedWait(pres)
    /\ op' = NoOp
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, walk, sys, snap,
                    upSpent, viol, ram >>

(***************************************************************************)
(* Power. A cut may land anywhere, including between two flash writes of    *)
(* one operation -- that is the "power-cut position" the mandate names.     *)
(***************************************************************************)

VolatileCleared ==
    /\ ram'  = FALSE
    /\ tok'  = [live |-> FALSE, perms |-> {}, rp |-> NoRp]
    /\ plat' = [held |-> FALSE, verifies |-> FALSE, revoked |-> TRUE]
    /\ walk' = [open |-> FALSE, chan |-> NoChan]
    /\ pres' = [scope |-> NoOwner, cancelReq |-> FALSE, cancelBy |-> NoOwner,
                granted |-> "none", pressing |-> FALSE, spent |-> FALSE,
                usedBy |-> NoOwner]
    /\ op' = NoOp
    /\ upSpent' = FALSE

\* EVERY boot runs ensure_seed, not just the one at the end of a reset:
\* firmware/src/main.rs::main[ensure_seed] and tools/emu/src/device.rs::serve[let seeded]; one that cannot read
\* the fused key runs none, which this action, allowing more, over-approximates. A cut that stranded
\* the device mid-wipe therefore comes back WITH a seed and can hold usable
\* credentials again. Leaving it out made the model less permissive than the
\* firmware -- the one direction a safety argument cannot absorb.
\*
\* The boot is also where a RAM-only seed dies: a cut taken with the flash record
\* already deleted comes back with a FRESH seed and nothing that opens under the
\* old one, so KeepOpen/KeepSurv settle up here for whatever the wipe left.
\*
\* And it MAY mint the grant record if none stands (`ensure_ppuat`), which is how a
\* grant a PIN change revoked comes back -- as a record, issued to nobody. May,
\* because `ensure_seed` skips the mint on a vendor-soft-locked key (seed.rs::ensure_seed[if !locked])
\* and main.rs drops its error: a boot that leaves no record is the firmware's too.
BootEnsuresSeed ==
    /\ store' = [KeepOpen(store, store.seed) EXCEPT !.seed = TRUE]
    /\ snap'  = KeepSurv(snap, store.seed)
    /\ gate'  \in {gate, [gate EXCEPT !.ppuatRec = TRUE]}

\* A real power cycle: the RAM soft lock and its mismatch batch are gone
\* because the thing they were counting -- this power cycle -- has ended.
PowerCut ==
    /\ VolatileCleared
    /\ BootEnsuresSeed
    /\ lock' = [soft |-> FALSE, mism |-> 0, policyMism |-> 0]
    /\ sys'  = [warmBoot |-> FALSE, clock |-> 0]
    /\ pin'  = [pin EXCEPT !.retries = pin.retries]
    /\ UNCHANGED viol

\* A host-requestable warm reset (SCB::sys_reset -- vendor 0x1F P1=0, the
\* rescue twin, the phy config-write auto-reboot). crates/cfbk-device/src/lib.rs::persist_pin_lock[// Hand the clientPIN…pin_lock]
\* carries the PinLock across it from either transport; reset.rs::in_reset_window[now_ms] makes it CLOSE the reset window.
WarmReset ==
    /\ VolatileCleared
    /\ BootEnsuresSeed                 \* sys_reset re-enters main: same boot path
    /\ lock' = IF BugSoftLockLostOnWarmReset
                 THEN [soft |-> FALSE, mism |-> 0, policyMism |-> lock.policyMism]
                 ELSE [soft |-> lock.soft, mism |-> lock.mism,
                       policyMism |-> lock.policyMism]
    /\ sys'  = [warmBoot |-> TRUE, clock |-> 0]
    /\ UNCHANGED << pin, viol >>

Tick ==
    /\ sys.clock < MaxClock
    /\ sys' = [sys EXCEPT !.clock = sys.clock + 1]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, pres, walk, op, snap,
                    upSpent, viol, ram >>

\* expire_stale_sequences (state.rs[fn expire_stale_sequences…}]): an enumerate cursor idle past
\* STATEFUL_WALK_IDLE_MS is reset, WHATEVER opened it. The model closed a walk
\* only through the session token, and that docstring says in as many words why
\* the token is not enough -- "a `pcmr` token never expires", so a walk opened by
\* the persistent grant had no closer at all here. Modelled as always enabled,
\* like the other timers.
WalkExpires ==
    /\ ~BugWalkNeverExpires
    /\ walk.open
    /\ walk' = [open |-> FALSE, chan |-> NoChan]
    /\ UNCHANGED << pin, gate, store, lock, tok, plat, pres, sys, op, snap,
                    upSpent, viol, ram >>

(***************************************************************************)

Next ==
    \/ PressDown \/ PressUp \/ HostCancel \/ HostCancelLatched
    \/ WalkExpires \/ OtpCancelWait \/ LocalCeremonyEnds
    \/ \E o \in {Otp, Panel} : LocalCeremonyStart(o)
    \/ LocalPinWrong \/ LocalPinOk
    \/ TouchConfirm \/ TouchCancel \/ TouchTimeout
    \/ \E ps \in PermSets, r \in RPs \cup {NoRp} : GetPinToken(ps, r)
    \/ WrongPin \/ MintPpuat
    \/ SetPinStart \/ SetPinClearPpuat \/ SetPinWrite
    \/ ChangePinStart \/ ChangePinClearPpuat \/ ChangePinWrite
    \/ ChangePinRotateToken \/ StopUsingToken
    \/ \E r \in RPs, t \in Transports : RegisterStart(r, t)
    \/ RegisterTouched \/ RegisterRefused \/ RegisterWriteA \/ RegisterWriteB
    \/ \E t \in Transports : RegisterNdStart(t)
    \/ RegisterNdTouched \/ RegisterNdRefused
    \/ \E r \in RPs, t \in Transports : AssertStart(r, t)
    \/ AssertFinish \/ ConfigOp \/ BackupFinalize \/ DeviceUnlock
    \/ \E ch \in Channels, r \in RPs \cup {NoRp} : CmBeginViaToken(ch, r)
    \/ \E ch \in Channels : CmBeginViaPpuat(ch)
    \/ \E ch \in Channels : CmNext(ch)
    \/ \E r \in RPs : DeleteCredStart(r)
    \/ DeleteCredWriteA \/ DeleteCredWriteB
    \/ ResetStart \/ ResetRefused \/ ResetConfirmed
    \/ ResetSweepSecrets \/ ResetSweepGates \/ ResetFinish \/ ResetAborts
    \/ PowerCut \/ WarmReset \/ Tick

Spec == Init /\ [][Next]_vars

\* Canonical roster for phase-5 R1o. The refinement module owns one outcome
\* clause per name; adding a producer here without a clause fails its guard.
TokenOutcomeActions ==
    {"GetPinToken", "WrongPin", "MintPpuat", "LocalPinWrong", "LocalPinOk",
     "SetPinWrite", "ChangePinWrite", "RegisterTouched", "RegisterRefused",
     "RegisterWriteB", "RegisterNdTouched", "RegisterNdRefused",
     "AssertFinish", "ConfigOp", "BackupFinalize",
     "DeviceUnlock", "CmBeginViaToken", "CmBeginViaPpuat", "CmNext",
     "DeleteCredStart", "ResetRefused", "ResetFinish", "ResetAborts"}

(***************************************************************************)
(* LIVENESS. Every name an INVARIANTS block carries is a safety property --   *)
(* "the bad thing does not happen" -- and a device that starts a ceremony and *)
(* never finishes it satisfies all of them. A WEDGE is a liveness failure,    *)
(* and cfb-Key has shipped one, so the safety-only reading was a real blind    *)
(* spot rather than a theoretical one. Count them in the cfg, not here.       *)
(*                                                                            *)
(* A fairness assumption that is not true of the implementation makes its      *)
(* property meaningless, so each is justified against the code and the         *)
(* environment gets NONE of them.                                             *)
(***************************************************************************)

\* WEAK fairness, and weak is the right strength for all three: each of these is
\* continuously enabled from the moment it becomes enabled until it fires, so
\* strong fairness would buy nothing and would assert more than the code does.
\*
\* The worker is synchronous -- one `Exchange` at a time, under a lock, and the
\* dispatch runs to completion before the next is accepted (worker.rs[// dirty latch…// release edge]).
\* So every step that ADVANCES an in-flight sequence eventually happens: nothing
\* in the firmware can park one. What it cannot survive is a power cut, and
\* PowerCut is not fair, so "eventually" here still admits the cut.
\* WHAT MAKES THIS DISJUNCTION SOUND, and it is the thing E160 got wrong one
\* action over: `WF_vars(A \/ B)` promises only that SOME disjunct fires, which
\* is a fair reading of "the in-flight sequence advances" exactly while every
\* disjunct belongs to the SAME sequence. Every one of the twenty is gated on
\* `op.kind`, and `Idle` gates every *Start, so there is only ever one. Fold in
\* an action that can be enabled beside a sequence -- which is precisely what
\* folding `LocalCeremonyEnds` in here did -- and the promise is satisfied by the
\* other activity while this one waits for ever.
\*
\* `OpAdvancesIsOneActivity` is that argument as an invariant rather than as a
\* paragraph, and BugFairnessFoldsLocalCeremony is E160 verbatim.
OpAdvances ==
    \/ (BugFairnessFoldsLocalCeremony /\ LocalCeremonyEnds)
    \/ RegisterTouched \/ RegisterRefused \/ RegisterWriteA \/ RegisterWriteB
    \/ RegisterNdTouched \/ RegisterNdRefused
    \/ AssertFinish
    \/ SetPinClearPpuat \/ SetPinWrite
    \/ ChangePinClearPpuat \/ ChangePinWrite \/ ChangePinRotateToken
    \/ DeleteCredWriteA \/ DeleteCredWriteB
    \/ ResetRefused \/ ResetConfirmed \/ ResetSweepSecrets \/ ResetSweepGates
    \/ ResetFinish \/ ResetAborts

\* The presence wait times out on its own budget
\* (crates/cfbk-device/src/presence.rs::wait[if board.now_us().wrapping_sub(start) >= timeout_us…break Outcome::Timeout;]),
\* so it resolves with no finger and no cancel. This is the assumption that makes
\* every ceremony terminate, and it is the one the firmware most clearly owes.
\*
\* NOT fair, deliberately: PressDown, PressUp, HostCancel, HostCancelLatched,
\* PowerCut, WarmReset, Tick and every *Start. Assuming a user eventually
\* touches, a host eventually sends, or a device is eventually replugged would
\* prove liveness the device does not have.
\* Its OWN conjunct, not a disjunct of OpAdvances, and the difference is a
\* counterexample rather than a preference. WF over a disjunction only promises
\* that SOME disjunct fires, and a local ceremony is the first thing here that
\* can be in flight beside another sequence -- LocalCeremonyStart takes the
\* button, but setPIN and changePIN need only `Idle`. So a panel wait that had
\* taken its confirm sat open for ever while the PIN ladder kept OpAdvances
\* satisfied on its own, and EveryWaitReleases failed in 423 900 states.
\* Justified the same way worker.rs::handle_transport[// wait started…SCOPE_NONE] justifies the FIDO half: the
\* ceremony's own dispatch runs to completion and puts WAIT_SCOPE back.
FairSpec == Spec /\ WF_vars(OpAdvances)
                 /\ WF_vars(TouchTimeout)
                 /\ WF_vars(WalkExpires)
                 /\ WF_vars(LocalCeremonyEnds)

\* No wedge: a ceremony that has begun reaches quiescence, by finishing, by
\* being refused, or by losing power. This is the class the getAssertion wedge
\* belongs to, and no invariant in this file can see it.
EveryOpQuiesces == (op.kind # "none") ~> Idle

\* The touch is one physical button shared by every applet, so a wait that never
\* releases `WAIT_SCOPE` is not one stuck ceremony -- it is every later ceremony
\* on any transport, and a cancel that can reach across.
EveryWaitReleases == WaitOpen ~> (pres.scope = NoOwner)

\* A stateful enumerate cursor is a per-channel resource; one left open forever
\* is the same shape one leg down.
EveryWalkCloses == walk.open ~> ~walk.open

\* The one fairness conjunct that is a DISJUNCTION, checked rather than argued.
\* If no disjunct of OpAdvances can be enabled while the device is quiescent,
\* then every disjunct that IS enabled belongs to the single in-flight `op`, and
\* `WF_vars(OpAdvances)` means what its comment says. This is a safety invariant
\* over `Spec`, not a temporal property -- Fairness.cfg checks it at the liveness
\* constants, where `ENABLED` over twenty actions is affordable.
\*
\* The other three conjuncts are single actions and need no such argument;
\* formal/README.md carries the audit of all four.
OpAdvancesIsOneActivity == ENABLED OpAdvances => ~Idle

(***************************************************************************)
(* THE INVARIANTS. The names are load-bearing: each one below must appear   *)
(* on the Rust side, in the Kani harnesses and in the stateful fuzz         *)
(* targets, so one property can be traced end to end. formal/README.md      *)
(* carries the invariant -> Rust construct table; count them there.         *)
(***************************************************************************)

\* A `"Name" \notin viol` clause is only as strong as the completeness of the
\* assignments that populate it, and an action that should record and does not
\* makes its invariant silently pass. So each of the three below leads with
\* whatever part of the property can be read out of the STATE -- those clauses
\* need no cooperation from any action and cannot be defeated by forgetting one
\* -- and keeps the ghost only for the part that is genuinely about a STEP.
\* Where a ghost clause survives, the comment says which actions must maintain
\* it, exhaustively.

\* No protected operation completes without the live authorization its own
\* gate requires -- the token and its permission, the retry budget, the soft
\* lock, the reset window, the walk's owning channel.
\*
\* Ghost half: the reset window, the walk's owning channel, the retry budget and
\* soft lock, the touch, and a token step admitted against policy. WHICH actions
\* record it is DERIVED and owned in assurance/ghost_actions.toml, held there by
\* scripts/checks/ghost_gate.py -- 21 actions over 24 routes. This comment used to name
\* them and called the list eleven; it named nine of the 21 nowhere and nothing
\* compared the sentence to the set, which is the shape a ghost clause fails in.
NoAuthorizationBypass ==
    /\ "NoAuthorizationBypass" \notin viol
    \* CTAP 2.1 6.5.5.7: once a user-presence test is spent the token carries
    \* largeBlobWrite and nothing else, so nothing can ride that touch -- not
    \* the authenticatorConfig the advisory named and not a second assertion.
    /\ (upSpent /\ tok.live) => tok.perms = {}
    \* The RAM soft lock must reflect the policy it stands for: MismatchLimit
    \* consecutive mismatches and no real power cycle since (crates/cfbk-device/src/lib.rs::persist_pin_lock[// Hand the clientPIN…pin_lock]).
    /\ (lock.policyMism >= MismatchLimit) => lock.soft

\* A presence decision produced for one transport is never applied to
\* another: neither a confirm (one hold, one ceremony) nor a cancel.
\*
\* Ghost half: TouchConfirm only. TouchConfirm rewrites `usedBy` in the same
\* step it reads it, so the pre-state -- which transport the current hold has
\* already served -- is visible to nothing else.
NoCrossTransportTouchConsumption ==
    /\ "NoCrossTransportTouchConsumption" \notin viol
    \* The cancel half reads structurally: TouchCancel leaves `cancelBy`
    \* standing, so a decision wearing the wrong owner's name is a state.
    /\ (pres.granted = "cancel") => (pres.cancelBy = pres.scope)

\* A grant that has been invalidated -- by a PIN change, a PIN set, a reset,
\* stopUsingPinUvAuthToken or a power cycle -- never authorizes again.
\*
\* Ghost half: the rpId binding, which is the one way to use a grant that is
\* live and yet not yours (RegisterStart, AssertStart, ConfigOp,
\* CmBeginViaToken, DeleteCredStart via TokenBypass; CmBeginViaPpuat for a
\* stale persistent record). It leaves no bad state behind -- only a bad step.
NoTokenAfterInvalidation ==
    /\ "NoTokenAfterInvalidation" \notin viol
    \* Every path that retires a session token must leave nothing behind that
    \* still opens a door. `verify_token` is a MAC over bytes that stay put, so
    \* zero permissions is the whole defence (state.rs::stop_using_token[self.paut.in_use = false;…self.paut.permissions = 0;]).
    /\ ~(plat.held /\ plat.revoked /\ tok.perms # {})
    \* And every path that revokes the persistent grant must DELETE the record,
    \* not merely stop honouring it (clientpin.rs::set_pin[// No PIN…let res], clientpin.rs::change_pin[// step 15 calls…let res]).
    /\ ~(gate.ppuat /\ gate.ppuatStale)

\* The three flash-shaped invariants below are asserted over QUIESCENT states
\* only (`Idle`), and that is the strong reading rather than a weakening. A
\* multi-write sequence is necessarily inconsistent between its writes; what
\* matters is whether an inconsistency can SURVIVE. PowerCut sets op' = NoOp,
\* so every state a cut can leave the device in -- and then serve requests
\* from -- is quiescent. Asserting them mid-sequence would instead report
\* every non-atomic write as a defect.

\* No live secret sits behind a gate record that is no longer there: a usable
\* credential on a key that has ever had a PIN implies the PIN record, and a
\* persistent grant with credentials to read implies the PIN that bought it.
\*
\* The second half stays a ghost DELIBERATELY, and CmBeginViaPpuat is its only
\* writer. The structural form -- `gate.ppuat => pin.set`, no stranded issued
\* grant may exist at all -- is a strictly stronger claim than the fix under
\* consideration: FixPpuatRequiresPin refuses the record at the guard and
\* leaves it stranded, so a structural clause would call the accepted fix a
\* defect. What the invariant is about is REACHABILITY, and reachability here
\* is a step.
NoAccessibleSecretWithoutGate ==
    /\ "NoAccessibleSecretWithoutGate" \notin viol
    /\ Idle => ((store.cred # {} /\ SeedReachable /\ pin.everSet) => pin.set)
    \* AND THE STRUCTURAL FORM, which this invariant could not carry until
    \* eab4b5c: no stranded issued grant may EXIST, not merely be refused. It was
    \* a strictly stronger claim than the fix under consideration while
    \* FixPpuatRequiresPin was the only defence -- that fix refuses the record and
    \* leaves it stranded, so the clause would have called the accepted fix a
    \* defect. With the grant swept in phase 1 the state is unreachable, because
    \* phase 2 provably cannot start until phase 1 is empty, and unreachable is
    \* the claim worth making. BugPpuatIsAGate is the tree that cannot make it.
    \* It reads the ISSUED grant: since ea63a56 a record with no PIN is the factory
    \* state, and it strands nothing until some platform is handed it.
    /\ Idle => (gate.ppuat => pin.set)

(***************************************************************************)
(* TWO FACTS THE MODEL HAS BEEN RELYING ON IN PROSE. Neither is one of the  *)
(* six, and neither is a security requirement -- each is a structural       *)
(* property of the shipped tree that an ARGUMENT elsewhere in this file     *)
(* rests on. An argument nothing checks is the shape that has cost this     *)
(* model most, so both are asserted on Shipped.cfg and both carry a mutant. *)
(***************************************************************************)

\* WHY SeedReachable's `ram` disjunct is inert. `DeviceUnlock` needs a live flash
\* seed and `ResetConfirmed` drops the RAM copy ahead of the flash one, so the
\* second home never outlives the first -- measured once over 17 190 324 states,
\* written into the README, and then relied on. Asserting it makes the day it
\* stops being true a RED row rather than a discovery: the disjunct would start
\* doing work, and the three clauses restated in terms of it with it.
\* BugStateResetAfterWipe is the tree where it is false, which is exactly the
\* regression that made the disjunct necessary.
RamNeverOutlivesFlashSeed == ram => store.seed

\* ConfigGuard carries no `pin.set` conjunct because config.rs::authenticator_config[verify_token…PERM_ACFG == 0 {] does not,
\* and the justification for the model's own `~(gate.alwaysUv /\ ~pin.set)` on
\* makeCredential and getAssertion is the same sentence: a live token implies a
\* PIN was set on every reachable path. That sentence was refuted once already --
\* modelling only the `keydev_dec` half of `ctx.state.reset()` left a live token
\* outliving the deletion of EF_PIN -- and the repair put it back without
\* checking it. Measured now rather than argued: with the conjunct removed from
\* both call sites the reachable space is bit-identical AND the transition count
\* is unchanged, so it disables nothing, because this holds.
NoLiveTokenWithoutPinRecord == tok.live => pin.set

\* Every live credential is reachable by the management surface: enumerateRPs
\* and the trusted-display Passkeys view both walk EF_RP, so a credential
\* without its RP entry can be authenticated with but neither listed nor
\* deleted (credential.rs::credential_store[let total…// scans EF_CRED], audit run-35).
NoUnmanageableCredential == Idle => store.cred \subseteq store.rpent

\* No prefix of an authenticatorReset -- torn or complete -- leaves a
\* surviving usable secret whose gate has already gone (reset.rs::wipe[// cfbk_piv…ctx.state.reset();]).
\* Shipped twin: reset_tests.rs::a_torn_reset_never_unseals_a_surviving_seed.
\*
\* THE THREE CLAUSES ARE NAMED because `Solo_*` names an INVARIANT and never a
\* clause, and that turned out to matter: all four reset-family mutants reported
\* this invariant and all four traces were the THIRD clause, so "caught by the
\* invariant that names it" was true while two thirds of the invariant had no
\* owner at all. A conjunction is only as tested as its weakest clause, and
\* nothing in the apparatus could see which one that was. `SoloClause_*.cfg`
\* names one clause and one mutant; formal/README.md carries the ownership grid
\* those runs produced.
ResetKeepsThePinGate ==
    (Idle /\ snap.seen) =>
      ((snap.surv # {} /\ SeedReachable /\ snap.pin) => pin.set)

ResetKeepsTheAlwaysUvGate ==
    (Idle /\ snap.seen) =>
      ((snap.surv # {} /\ SeedReachable /\ snap.auv) => gate.alwaysUv)

\* The run-36 direction, and the one whose gate reads backwards: the OWNER's seed
\* still live with EF_BACKUP_SEALED gone means the wipe re-opened a one-time
\* export window over a seed it did not manage to destroy.
ResetKeepsTheBackupSeal ==
    (Idle /\ snap.seen) => ((snap.seed /\ snap.sealed) => gate.backupSealed)

ResetNeverWeakensSurvivingState ==
    /\ ResetKeepsThePinGate
    /\ ResetKeepsTheAlwaysUvGate
    /\ ResetKeepsTheBackupSeal

=============================================================================
