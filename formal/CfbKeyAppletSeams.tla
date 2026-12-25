--------------------------- MODULE CfbKeyAppletSeams ---------------------------
(*****************************************************************************)
(* SPDX-License-Identifier: AGPL-3.0-only                                    *)
(* Copyright (C) 2026 cfb-Key contributors                                    *)
(*                                                                           *)
(* The CROSS-APPLET SEAMS, and only the seams. Not PIV, not OpenPGP, not     *)
(* OATH: none of their command sets is here, none of their crypto, none of   *)
(* their file layouts. What is here is the question those command sets keep  *)
(* getting wrong -- WHO HOLDS WHICH SECURITY STATUS, and WHAT ENDS IT.       *)
(*                                                                           *)
(* WHY THIS IS A SECOND MODULE rather than more of                           *)
(* CfbKeySecurityState.tla. Those two state machines share no variable, and   *)
(* that is a measured claim rather than a convenience: the CCID side owns a  *)
(* Dispatcher and the only instances of openpgp / oath / piv / otp /         *)
(* management / rescue / vendor (crates/cfbk-device/src/ccid.rs[struct CcidApplets…enabled_caps: u16,]),      *)
(* while the CTAPHID side owns a SEPARATE Dispatcher whose applet array is   *)
(* literally one element, its own VendorApplet                               *)
(* (crates/cfbk-device/src/ctap.rs::security_trace_snapshot[EF_RP…EF_PIN]). PIV, OpenPGP and OATH are not    *)
(* reachable over CTAPHID at all, so no status can be established on one     *)
(* transport and honoured on the other. A product of the two models would    *)
(* therefore multiply 17 million states by this module's own and buy exactly *)
(* zero new interleavings. What they DO share -- one flash, one button -- is *)
(* represented here as events (FactoryWipe, PowerCycle) rather than as       *)
(* shared state, and that is stated as the abstraction it is.                *)
(*                                                                           *)
(* THE METHOD is the sibling module's: each protected step carries a *Guard  *)
(* (what the Rust tests, mutable by a Bug* switch) and a *Policy (what the   *)
(* requirement is, never mutated); a step its Policy forbids records the     *)
(* violated invariant's name. Every Bug* rebuilds a defect this repo has     *)
(* actually shipped and fixed, and each must make TLC produce a              *)
(* counterexample.                                                           *)
(*****************************************************************************)
EXTENDS Naturals

(* Mutation switches. All FALSE is the shipped tree. *)
CONSTANTS
    \* crates/cfbk-sdk/src/applet.rs::process[if let Some(c) = self.current…}] -- a SELECT of a DIFFERENT AID deselects the
    \* applet that was current, and the deselect is what resets its session.
    BugSelectKeepsOtherApplet,
    \* 637ed98 taken back out: PIV, OpenPGP and OATH's VALIDATE reset on EVERY
    \* select, ignoring the `reselect` flag the trait hands them.
    BugReselectResetsStatus,
    \* The OTHER half of the same recorder: OATH's exemption from it, removed.
    \* The claim covers every applet's status but OATH's OTP PIN, exempted in the
    \* WRITER rather than in the invariant; widen it to the PIN and the shipped
    \* tree is red for a drop the applet does on purpose.
    BugOathReselectUnrecorded,
    \* crates/cfbk-device/src/ccid.rs::reset_card[// Drop the selected applet…self.disp.reset_card] -- the ICC power transition.
    BugCardResetKeepsStatus,
    \* e5da38b taken back out: PW3, the admin PIN, standing in for PW1/PW2 on
    \* PSO:CDS, PSO:DECIPHER and INTERNAL AUTHENTICATE.
    BugAdminOpensKeyOps,
    \* aa47867 taken back out: a failed OTP-PIN CHANGE that leaves the standing
    \* authentication open, so the budget can be burned through the door that
    \* does not close.
    BugFailedChangeKeepsStatus,
    \* crates/cfbk-piv/src/auth.rs::spend_pin[// is_key…self.sess.pin_fresh = false;] -- the PIN-policy-ALWAYS slot spends
    \* its freshness, so one VERIFY authorises one key operation.
    BugPinFreshNotSpent,
    \* The selection clamp removed: `pin_fresh` outlives the `has_pin` status it
    \* refines. `pfresh` remains the requirement-side copy that exposes the split.
    BugPinFreshOutlivesPin,
    \* The same shape one applet over: crates/cfbk-openpgp/src/keys.rs::spend_one_shot_pw1[// PW1 valid…sess.has_pw1 = false;],
    \* `spend_one_shot_pw1` clearing has_pw1 under the one-shot PW status.
    BugSigPinNotSpent,
    \* The REQUIREMENT half of the one-shot spend, widened off the reference it
    \* belongs to: EF_PW_PRIV[0] = 0 makes PW1 no. 81 valid for one PSO:CDS and
    \* says nothing about no. 82, so a DECIPHER that spent `psig` would retire a
    \* freshness the implementation still holds.
    BugDecipherGhostSpentLikeSig,
    \* The same widening on the IMPLEMENTATION half: a PW1.82 key operation under
    \* the one-shot status spends PW1.81 as a signature does.
    BugDecipherPinSpentLikeSig,
    \* The requirement ghost's two per-reference answers, each turned: `psig`
    \* armed by a VERIFY of any reference, and kept by a refused PW1 change.
    BugAnyPgpVerifyArmsSig,
    BugRefusedPw1ChangeKeepsSig,
    \* A user status opening the ADMIN surface -- the reverse of
    \* BugAdminOpensKeyOps, and unfalsifiable until the surface existed.
    BugUserStatusOpensAdmin,
    \* The admin REQUIREMENT naming one status, PW3, for both applets' surfaces.
    BugAdminPolicyIgnoresApplet,
    \* A key operation refused past its gate leaves a one-shot PW1.81 standing,
    \* where PSO:CDS and ATTEST spend it served or refused, as a YubiKey 5.8.0 does.
    BugRefusedSigPinNotSpent,
    \* A refused OATH access-code VALIDATE that GRANTS the unlock. The refusal
    \* rule exempts that action entirely, so nothing could tell the two apart.
    BugRefusedValidateGrants,
    \* A USER status writing the PW status byte -- PUT DATA C4 is PW3's
    \* (crates/cfbk-openpgp/src/putdata.rs[fn write_authorized…}]). Its own switch rather than a
    \* share of BugUserStatusOpensAdmin, for the reason BugUnscopedOtpCancel has
    \* its own: a second gate on the same requirement, in a different function.
    BugPwStatusIgnoresAdmin,
    \* The two EXEMPT refusals, each taken back out. PIV's CHANGE REFERENCE DATA
    \* clearing the standing status -- SP 800-73-4 pt2 3.2.2/3.2.3 say it does
    \* not, and a YubiKey 5.7.4 was measured keeping it -- and a refused OATH
    \* access-code VALIDATE dropping the standing unlock, where a MAC
    \* challenge-response has no retry counter for a refusal to protect.
    BugPivChangeResetsStatus,
    BugRefusedValidateDropsUnlock,
    \* The access-code REMOVAL (`73 00`) reached without the validated status.
    \* cmd_set_code's whole body -- install and remove alike -- sits behind one
    \* gate (crates/cfbk-oath/src/lib.rs::cmd_set_code[if !self.validated…}]); this is the remove half taken
    \* out from under it. The hole was RECORDED for two revisions as
    \* definitionally invisible: NoStatusOutsideItsSelection's oathCode
    \* exemption fires exactly when ~oathCodeSet, which the removal itself sets,
    \* so no state the removal produces can ever trip it. Closing it needed a
    \* recorder at the STEP, not a change to the exemption.
    BugRemoveCodeUnvalidated,
    \* THE OATH DEFAULT-OPEN FAMILY. `validated = !code_set`
    \* (crates/cfbk-oath/src/lib.rs::new[presence,…validated: true,]) is restated in five places below, and
    \* each of these widens ONE of them the single way a state predicate can see:
    \* a PROVISIONED applet left open. The other direction -- a code-less OATH
    \* that LOCKS -- is refuted by nothing here and is recorded as owed.
    \*
    \* A fresh card handing out the OTP PIN as well, which is `Session::new()`
    \* defaulting both of OATH's flags from the one default-open rule.
    BugFreshCardOpensOtpPin,
    \* A deselect that leaves a provisioned OATH unlocked
    \* (crates/cfbk-oath/src/lib.rs::deselect[// from whether…*chain = Chain::None;] ignoring `code_set`).
    BugDeselectKeepsOathUnlock,
    \* The same fact one path over: a card reset or a power cycle that rebuilds
    \* the applet with the unlock still standing.
    BugResetKeepsOathUnlock,
    \* `Fs::factory_wipe` WITHOUT the reboot its caller queues after it: the
    \* flash is defaulted and every in-RAM status stands over the new verifiers.
    \* The model folds wipe and reboot into one step; this is that fold undone.
    BugWipeWithoutItsReboot,
    \* The exemption INSIDE the invariant, removed. The shipped tree goes red
    \* under it, which is what says the exemption is reached and load-bearing
    \* rather than a clause nothing branches on.
    BugCodelessOathIsAStatus

\* The three CCID applets that carry an in-RAM security status. `NoApplet` is
\* `Dispatcher::current = None` (crates/cfbk-sdk/src/applet.rs[current: Option<usize>,]): nothing
\* selected, which is where a card reset leaves the dispatcher.
Piv      == "piv"
Pgp      == "pgp"
Oath     == "oath"
NoApplet == "none"
Applets  == {Piv, Pgp, Oath}

\* The authentication references, per applet. PIV's PIN and its 9B management
\* key; OpenPGP's three (PW1 no. 81 signs, PW1 no. 82 deciphers, PW3 administers
\* -- crates/cfbk-openpgp/src/pin.rs[struct Session…}]); OATH's access-code unlock and its
\* separate OTP PIN (crates/cfbk-oath/src/lib.rs[// SELECT resets…otp_pin_verified: bool,]).
Refs == {"pivPin", "pivMgm", "pw1", "pw2", "pw3", "oathCode", "oathOtpPin"}

RefOwner(r) ==
    IF r \in {"pivPin", "pivMgm"} THEN Piv
    ELSE IF r \in {"pw1", "pw2", "pw3"} THEN Pgp
    ELSE Oath

InvNames == { "NoKeyOpOnTheAdminStatus", "NoStatusAfterARefusedAuth",
              "ReselectPreservesAccessStatus",
              "ExemptRefusalPreservesStatus",
              "AccessCodeRemovalNeedsTheCode" }

VARIABLES
    sel,    \* Dispatcher::current            (crates/cfbk-sdk/src/applet.rs[current: Option<usize>,])
    held,   \* [Refs -> BOOLEAN]: the in-RAM security statuses
    \* PIV's `pin_fresh` -- the UNSPENT half of `has_pin`, which a PIN-policy
    \* ALWAYS key operation consumes (crates/cfbk-piv/src/lib.rs[// slot spends…impl Session]). The
    \* only status here that is a two-part thing.
    fresh,
    \* Whether OATH has an access code provisioned. It decides what a new SELECT
    \* means: `validated = !code_set` (crates/cfbk-oath/src/lib.rs::select[self.validated = !code_set]), so a
    \* code-less applet is unlocked by design and only a provisioned one has a
    \* status a SELECT elsewhere can take away.
    oathCodeSet,
    \* Whether PW1 is the one-shot kind: EF_PW_PRIV[0] = 0 makes PW1.81 valid for
    \* exactly one PSO:CDS (crates/cfbk-openpgp/src/keys.rs::spend_one_shot_pw1[// PW1 valid…sess.has_pw1 = false;]), which is
    \* `pin_fresh` on the other applet. Host-writable through PUT DATA C4.
    oneShotSig,
    \* Ghost: the PW1.81 freshness the requirement leaves behind, spent under the
    \* one-shot status by every signature or ATTEST past its gate, served or
    \* refused. Its `held` twin may be left standing by a Bug* switch; this may not.
    psig,
    \* Ghost: the freshness the REQUIREMENT leaves behind, always spent by a key
    \* operation. `fresh` is what the Rust holds and a Bug* switch may stop
    \* spending; this is what it should have been, and the two are equal in every
    \* state of the shipped tree. Without it BugPinFreshNotSpent was a mutant
    \* nothing caught: leaving `fresh` standing also leaves the Policy that reads
    \* `fresh` satisfied, so a second key operation on one VERIFY looked legal.
    pfresh,
    \* Ghost: the reference whose authentication was most recently REFUSED and
    \* not since re-authenticated. Its writers are enumerated at
    \* NoStatusAfterARefusedAuth; nothing else may write it.
    refused,
    viol    \* ghost: the set of invariant names some step has violated

vars == << sel, held, fresh, pfresh, oneShotSig, psig, oathCodeSet,
           refused, viol >>

NoRef == "noref"

TypeOK ==
    /\ sel   \in Applets \cup {NoApplet}
    /\ held  \in [Refs -> BOOLEAN]
    /\ fresh \in BOOLEAN
    /\ pfresh \in BOOLEAN
    /\ oneShotSig \in BOOLEAN
    /\ psig \in BOOLEAN
    /\ oathCodeSet \in BOOLEAN
    /\ refused \in Refs \cup {NoRef}
    /\ viol  \in SUBSET InvNames

\* `oathCode` starts TRUE and stays TRUE while no code is provisioned: OATH is
\* default-OPEN, unlike the other two (crates/cfbk-oath/src/lib.rs::new[presence,…validated: true,]).
Init ==
    /\ sel   = NoApplet
    /\ held  = [r \in Refs |-> r = "oathCode"
                                \/ (BugFreshCardOpensOtpPin /\ RefOwner(r) = Oath)]
    /\ fresh = FALSE
    /\ pfresh = FALSE
    /\ oneShotSig = FALSE
    /\ psig = FALSE
    /\ oathCodeSet = FALSE
    /\ refused = NoRef
    /\ viol  = {}

\* Every status an applet owns, gone. This is `Session::reset`
\* (crates/cfbk-piv/src/lib.rs::reset[fn reset(&mut self) {…}]), `pin::Session::reset`
\* (crates/cfbk-openpgp/src/pin.rs[fn reset…}]) and OATH's `deselect`
\* (crates/cfbk-oath/src/lib.rs::deselect[// from whether…*chain = Chain::None;]) -- three functions, one meaning.
ClearedFor(h, a) ==
    [r \in Refs |-> IF RefOwner(r) = a
                      THEN (r = "oathCode"
                              /\ (~oathCodeSet \/ BugDeselectKeepsOathUnlock))
                      ELSE h[r]]

AllCleared ==
    [r \in Refs |-> r = "oathCode" /\ (~oathCodeSet \/ BugResetKeepsOathUnlock)]

(***************************************************************************)
(* SELECT. crates/cfbk-sdk/src/applet.rs::process[let found…None => Sw::FILE_NOT_FOUND,] -- the ONE place that       *)
(* decides what a selection does to the applet that was current.           *)
(***************************************************************************)

\* `reselect` is `self.current == Some(i)`, so a SELECT of the SAME AID runs no
\* deselect at all. PIV and OpenPGP therefore keep everything (637ed98: SP
\* 800-73-4 pt2 3.1.1 makes it a `shall`, OpenPGP 3.4.1 4.2 says access status
\* holds until a select to a DIFFERENT DF, and a YubiKey 5.7.4 was measured
\* keeping all of it). OATH keeps its VALIDATE too, as a YubiKey 5.8.0 was measured
\* doing, and drops only the OTP PIN: Nitrokey's, so no oracle speaks for it, and
\* never inherited across a SELECT (crates/cfbk-oath/src/lib.rs::select[// applet is open…self.otp_pin_verified = false;]).
Reselect(a) ==
    /\ sel = a
    /\ held' = IF BugReselectResetsStatus THEN ClearedFor(held, a)
               ELSE IF a = Oath THEN [held EXCEPT !["oathOtpPin"] = FALSE]
               ELSE held
    \* Parenthesised: `=` binds TIGHTER than `/\` in TLA+, so without them
    \* this reads `(fresh' = held'["pivPin"]) /\ fresh` -- an extra guard
    \* requiring `fresh`, which disabled both SELECT actions outright.
    /\ fresh' = IF BugPinFreshOutlivesPin THEN fresh
                  ELSE (held'["pivPin"] /\ fresh)
    /\ pfresh' = (held'["pivPin"] /\ pfresh)
    \* The conformance recorder. Every applet must come through a re-SELECT with
    \* everything standing but OATH's OTP PIN, the recorded exception; the switch
    \* is that exemption taken out of the requirement rather than out of the step
    \* above -- the two clauses fail apart, which is why they are two.
    /\ viol' = IF held' = held
                  \/ (a = Oath /\ ~BugOathReselectUnrecorded
                      /\ held' = [held EXCEPT !["oathOtpPin"] = FALSE])
                 THEN viol ELSE viol \cup {"ReselectPreservesAccessStatus"}
    /\ UNCHANGED << sel, oneShotSig, psig, oathCodeSet, refused >>

\* A SELECT of a different AID: `applets[c].deselect(ctx)` runs on the applet
\* that was current, THEN `current` moves. The new applet's own select clears
\* nothing of its own for PIV/OpenPGP -- it has nothing, because its own
\* deselect ran when it lost the selection.
SelectOther(a) ==
    /\ sel # a
    \* Two resets, not one: the applet losing the selection runs `deselect`, and
    \* the one gaining it runs its own `select` with reselect = FALSE. The bug
    \* removes only the first -- the new applet still clears itself, which is why
    \* the defect is invisible from the newly selected applet's own side.
    /\ held' = IF BugSelectKeepsOtherApplet
                 THEN ClearedFor(held, a)
                 ELSE ClearedFor(IF sel = NoApplet THEN held
                                                   ELSE ClearedFor(held, sel),
                                 a)
    \* `pin_fresh` is the unspent half of `has_pin` and never outlives it.
    \* Parenthesised: `=` binds TIGHTER than `/\` in TLA+, so without them
    \* this reads `(fresh' = held'["pivPin"]) /\ fresh` -- an extra guard
    \* requiring `fresh`, which disabled both SELECT actions outright.
    /\ fresh' = IF BugPinFreshOutlivesPin THEN fresh
                  ELSE (held'["pivPin"] /\ fresh)
    /\ pfresh' = (held'["pivPin"] /\ pfresh)
    /\ psig' = (held'["pw1"] /\ psig)
    /\ sel' = a
    /\ UNCHANGED << oneShotSig, oathCodeSet, refused, viol >>

(***************************************************************************)
(* Authentication. One shape per applet, because the applets genuinely      *)
(* disagree about what a refusal costs -- see the invariant's comment.      *)
(***************************************************************************)

\* PIV VERIFY (crates/cfbk-piv/src/lib.rs::verify[return Sw::PIN_BLOCKED;…// order too]): success sets has_pin AND
\* pin_fresh, refusal clears both, through `Session::set_pin`
\* (crates/cfbk-piv/src/lib.rs[fn set_pin…}]) which is the only writer of either.
PivVerify(ok) ==
    /\ sel = Piv
    /\ held' = [held EXCEPT !["pivPin"] = ok]
    /\ fresh' = ok
    /\ pfresh' = ok
    /\ refused' = IF ok THEN (IF refused = "pivPin" THEN NoRef ELSE refused)
                        ELSE "pivPin"
    /\ UNCHANGED << sel, oneShotSig, psig, oathCodeSet, viol >>

\* PIV CHANGE REFERENCE DATA / RESET RETRY COUNTER take no `&mut Session` at all
\* (crates/cfbk-piv/src/lib.rs[// shall be decremented…// change_pin]), so a refused change costs the standing
\* status NOTHING. Deliberate, and settled by measurement rather than taste:
\* SP 800-73-4 pt2 3.2.2/3.2.3 say the security status is unchanged and a real
\* YubiKey keeps it.
\*
\* It was `UNCHANGED vars` -- a stutter step, which `[][Next]_vars` admits
\* anyway, so the action was indistinguishable from not existing and the
\* exemption it stands for was a comment. The KEEP is a requirement in its own
\* right and it now has the pair every other requirement here carries.
PivChangeRefused ==
    /\ sel = Piv
    /\ held'   = IF BugPivChangeResetsStatus
                   THEN [held EXCEPT !["pivPin"] = FALSE] ELSE held
    /\ fresh'  = IF BugPivChangeResetsStatus THEN FALSE ELSE fresh
    /\ pfresh' = IF BugPivChangeResetsStatus THEN FALSE ELSE pfresh
    /\ viol'   = IF held' = held /\ fresh' = fresh
                   THEN viol ELSE viol \cup {"ExemptRefusalPreservesStatus"}
    \* NOT a writer of `refused`, and that is the whole content of the rule.
    /\ UNCHANGED << sel, oneShotSig, psig, oathCodeSet, refused >>

\* OpenPGP clears EXACTLY the addressed reference, and it keys the clear on the
\* FID it compared rather than on P2 (crates/cfbk-openpgp/src/pin.rs::clear_access_status[// SEC-SEAM-002…has_pw3 = false; }]):
\* RESET RETRY COUNTER compares EF_RC while passing p2 = 0x81, so a wrong
\* resetting code must leave PW1.81 standing.
PgpVerify(r, ok) ==
    /\ sel = Pgp
    /\ r \in {"pw1", "pw2", "pw3"}
    /\ held' = [held EXCEPT ![r] = ok]
    /\ psig' = IF r = "pw1" \/ BugAnyPgpVerifyArmsSig THEN ok ELSE psig
    /\ refused' = IF ok THEN (IF refused = r THEN NoRef ELSE refused) ELSE r
    /\ UNCHANGED << sel, fresh, pfresh, oneShotSig, oathCodeSet, viol >>

\* A refused CHANGE clears the addressed reference too -- the same writer
\* (crates/cfbk-openpgp/src/pin.rs::check_pin[// clears exactly…// admin surface]), which is where OpenPGP and PIV part
\* company.
PgpChangeRefused(r) ==
    /\ sel = Pgp
    /\ r \in {"pw1", "pw2", "pw3"}
    /\ held' = [held EXCEPT ![r] = FALSE]
    /\ psig' = IF r = "pw1" /\ ~BugRefusedPw1ChangeKeepsSig THEN FALSE ELSE psig
    /\ refused' = r
    /\ UNCHANGED << sel, fresh, pfresh, oneShotSig, oathCodeSet, viol >>

\* OATH VERIFY PIN (crates/cfbk-oath/src/lib.rs::cmd_verify_otp_pin[// correct PIN…self.otp_pin_verified = true;]) clears BOTH flags at
\* entry and re-sets them only on success, the access code's only as far as it
\* stood: the PIN opens a code-less applet and the password safe, never a code.
OathVerifyOtpPin(ok) ==
    /\ sel = Oath
    /\ held' = [held EXCEPT !["oathOtpPin"] = ok,
                            !["oathCode"] = ~oathCodeSet \/ (ok /\ held["oathCode"])]
    /\ refused' = IF ok THEN (IF refused = "oathOtpPin" THEN NoRef ELSE refused)
                        ELSE "oathOtpPin"
    /\ UNCHANGED << sel, fresh, pfresh, oneShotSig, psig, oathCodeSet, viol >>

\* aa47867: a refused CHANGE of the OTP PIN drops the standing authentication,
\* both halves (crates/cfbk-oath/src/lib.rs::cmd_change_otp_pin[self.validated = false;…self.otp_pin_verified = false;]). Before it, `0xB2` VERIFY
\* closed the safe on a wrong PIN and `0xB3` CHANGE did not -- so the whole retry
\* budget could be burned through CHANGE while GET CREDENTIAL went on serving
\* the stored password.
OathChangeRefused ==
    /\ sel = Oath
    /\ held' = IF BugFailedChangeKeepsStatus
                 THEN held
                 ELSE [held EXCEPT !["oathOtpPin"] = FALSE,
                                   !["oathCode"] = ~oathCodeSet]
    /\ refused' = "oathOtpPin"
    /\ UNCHANGED << sel, fresh, pfresh, oneShotSig, psig, oathCodeSet, viol >>

\* The access code is a MAC challenge-response with NO retry counter, so a wrong
\* answer costs nothing and keeps the standing unlock
\* (crates/cfbk-oath/src/lib.rs::cmd_validate[// states left…proof) { return Sw::WRONG_DATA;]) -- measured on a YubiKey 5.7.4 from a
\* genuinely locked applet. Two failed-auth rules inside one applet, and this is
\* the second: it must NOT write `refused`, because nothing was refused that had
\* a budget to protect.
\* It must not GRANT, either, and that needed saying: exempting the action from
\* the refusal rule exempted it from everything, so a mutant that turned a
\* refused VALIDATE into a successful one was invisible -- `refused` provably
\* never takes the value "oathCode", so the ghost clause cannot reach that
\* reference at all. This is the Guard/Policy pair that can.
\* The two directions are DIFFERENT rules and each needs its own name: granting
\* on a refusal is the safety defect, dropping the standing unlock is the
\* conformance one (a YubiKey 5.7.4 keeps it, and there is no retry counter for
\* a refusal to protect). One recorder for both would have made the verdict
\* ambiguous the way four sibling call sites once made NoAuthorizationBypass's.
OathValidateRefused ==
    /\ sel = Oath
    /\ held' = IF BugRefusedValidateGrants
                 THEN [held EXCEPT !["oathCode"] = TRUE]
                 ELSE IF BugRefusedValidateDropsUnlock
                        THEN [held EXCEPT !["oathCode"] = FALSE] ELSE held
    /\ viol' = viol
         \cup (IF held'["oathCode"] /\ ~held["oathCode"]
                 THEN {"NoStatusAfterARefusedAuth"} ELSE {})
         \cup (IF held["oathCode"] /\ ~held'["oathCode"]
                 THEN {"ExemptRefusalPreservesStatus"} ELSE {})
    /\ UNCHANGED << sel, fresh, pfresh, oneShotSig, psig, oathCodeSet,
                    refused >>

\* SET CODE provisions the access code and re-locks, keeping the OTP PIN
\* (crates/cfbk-oath/src/lib.rs::cmd_set_code[// OTP PIN…self.validated = false;]): VERIFY PIN no longer opens a coded
\* applet, so the PIN is no second way past the code.
OathSetCode ==
    /\ sel = Oath
    /\ ~oathCodeSet
    /\ oathCodeSet' = TRUE
    /\ held' = [held EXCEPT !["oathCode"] = FALSE]
    /\ UNCHANGED << sel, fresh, pfresh, oneShotSig, psig, refused, viol >>

OathValidateOk ==
    /\ sel = Oath
    /\ held' = [held EXCEPT !["oathCode"] = TRUE]
    /\ UNCHANGED << sel, fresh, pfresh, oneShotSig, psig, oathCodeSet, refused, viol >>

\* `73 00` -- remove the access code (crates/cfbk-oath/src/lib.rs::cmd_set_code[TAG_KEY…MEMORY_FAILURE, };]): drop
\* EF_OATH_CODE and leave the applet default-open (the Rust sets `validated =
\* true` on the way out at crates/cfbk-oath/src/lib.rs::cmd_set_code[self.validated = true;], which over no code is
\* the same TRUE). The one gate is the command's own validated test at
\* crates/cfbk-oath/src/lib.rs::cmd_set_code[if !self.validated…}], shared with the install half; the
\* install-over-existing (replace) path stands behind the SAME gate, so this
\* action carries the rule for every code-set mutation.
RemoveCodeGuard  == IF BugRemoveCodeUnvalidated THEN TRUE ELSE held["oathCode"]
RemoveCodePolicy == held["oathCode"]

OathRemoveCode ==
    /\ sel = Oath
    /\ oathCodeSet
    /\ RemoveCodeGuard
    /\ viol' = IF RemoveCodePolicy
                 THEN viol ELSE viol \cup {"AccessCodeRemovalNeedsTheCode"}
    /\ oathCodeSet' = FALSE
    /\ held' = [held EXCEPT !["oathCode"] = TRUE]
    /\ UNCHANGED << sel, fresh, pfresh, oneShotSig, psig, refused >>

\* PIV's 9B mutual authenticate. Its own status, and it authorises the admin
\* surface only -- never a key operation, which is what `pin_satisfied`
\* (crates/cfbk-piv/src/auth.rs::pin_satisfied[// known gated…has_pin, }]) tests instead.
PivMgmAuth(ok) ==
    /\ sel = Piv
    /\ held' = [held EXCEPT !["pivMgm"] = ok]
    /\ refused' = IF ok THEN (IF refused = "pivMgm" THEN NoRef ELSE refused)
                        ELSE "pivMgm"
    /\ UNCHANGED << sel, fresh, pfresh, oneShotSig, psig, oathCodeSet, viol >>

(***************************************************************************)
(* The key operations -- the only steps whose AUTHORIZATION is at stake.    *)
(***************************************************************************)

\* e5da38b. PSO:CDS is PW1 no. 81 (3.4.1 7.2.10), PSO:DECIPHER and INTERNAL
\* AUTHENTICATE are PW1 no. 82 (7.2.11, 7.2.13), and NONE of the three names
\* PW3. The pre-fix guards were `!has_pw3 && !has_pw2` shaped, so the admin PIN
\* opened all three; a YubiKey 5.7.4 answers 6982 to PW3 alone on every one.
PgpKeyOpGuard(r) ==
    IF BugAdminOpensKeyOps THEN held[r] \/ held["pw3"] ELSE held[r]
PgpKeyOpPolicy(r) == held[r]

\* `spend_one_shot_pw1` and its callers' one decision, served or refused alike:
\* after a PSO:CDS past its PIN check (crates/cfbk-openpgp/src/pso.rs::pso[apdu.p1…}]) and
\* an ATTEST past its touch (crates/cfbk-openpgp/src/attest.rs::attest[apdu.p1…spend_one_shot_pw1(fs, sess);]).
PgpOneShotSpend(r) ==
    IF (r = "pw1" \/ BugDecipherPinSpentLikeSig) /\ oneShotSig
         /\ ~BugSigPinNotSpent
      THEN [held EXCEPT !["pw1"] = FALSE] ELSE held

\* The two decipher switches widen one half each, so `held["pw1"] = psig`
\* falls either way: a PW1.81 status dropped that the requirement keeps, or
\* kept after the requirement retired it.
PgpSigFreshness(r) ==
    IF (r = "pw1" \/ BugDecipherGhostSpentLikeSig) /\ oneShotSig
      THEN FALSE ELSE psig

\* A served key operation. ATTEST is PW1 no. 81's as well
\* (crates/cfbk-openpgp/src/attest.rs::attest[if !sess.has_pw1…}]), so `PgpKeyOp("pw1")` is a
\* signature or an attestation.
PgpKeyOp(r) ==
    /\ sel = Pgp
    /\ r \in {"pw1", "pw2"}
    /\ PgpKeyOpGuard(r)
    /\ viol' = IF PgpKeyOpPolicy(r) THEN viol
                                    ELSE viol \cup {"NoKeyOpOnTheAdminStatus"}
    /\ held' = PgpOneShotSpend(r)
    /\ psig' = PgpSigFreshness(r)
    /\ UNCHANGED << sel, fresh, pfresh, oneShotSig, oathCodeSet, refused >>

\* One refused past its gate -- a missed key or touch, bad input: no key
\* operation runs, so nothing is authorised and `viol` is untouched, and the
\* spend lands all the same. Its successors are PgpKeyOp's until the switch.
PgpKeyOpRefused(r) ==
    /\ sel = Pgp
    /\ r \in {"pw1", "pw2"}
    /\ PgpKeyOpGuard(r)
    /\ held' = IF BugRefusedSigPinNotSpent THEN held ELSE PgpOneShotSpend(r)
    /\ psig' = PgpSigFreshness(r)
    /\ UNCHANGED << sel, fresh, pfresh, oneShotSig, oathCodeSet, refused, viol >>

\* PUT DATA C4 -- the PW status byte that makes PW1.81 one-shot -- is an
\* ADMINISTRATIVE write, gated on PW3 by `write_authorized`
\* (crates/cfbk-openpgp/src/putdata.rs[fn write_authorized…}], called at
\* crates/cfbk-openpgp/src/lib.rs::handle_put_data[// moved the tag…SECURITY_STATUS_NOT_SATISFIED]), and it is the only writer of that
\* status. The gate was `held["pw3"]` and nothing else: an enabling conjunct with
\* no Policy, in the family this module's sibling README spends four sections on.
\* Removing it left the reachable space BIT-IDENTICAL at 666 distinct states,
\* while anyone who could select the applet could clear the one-shot flag and
\* then sign for ever on a single PW1 VERIFY -- the requirement
\* BugSigPinNotSpent exists to protect, taken from underneath rather than
\* through the door it watches.
PwStatusGuard  == IF BugPwStatusIgnoresAdmin
                    THEN held["pw3"] \/ held["pw1"] \/ held["pw2"]
                    ELSE held["pw3"]
PwStatusPolicy == held["pw3"]

PgpSetPwStatus(v) ==
    /\ sel = Pgp
    /\ PwStatusGuard
    /\ viol' = IF PwStatusPolicy THEN viol
                                 ELSE viol \cup {"NoKeyOpOnTheAdminStatus"}
    /\ oneShotSig' = v
    \* Parenthesised. `=` binds tighter than `/\`: without them this reads
    \* `(psig' = psig) /\ held["pw1"]`, an extra guard that disabled the action
    \* whenever PW1 was unverified -- and BugSigPinNotSpent went green over it.
    /\ psig' = (psig /\ held["pw1"])
    /\ UNCHANGED << sel, held, fresh, pfresh, oathCodeSet, refused >>

\* THE ADMIN SURFACE, which the invariant named and the module did not have.
\* PUT DATA of an administrative DO needs PW3 on OpenPGP and the 9B management
\* key on PIV -- never a user status. Without a step that reads `pivMgm` and
\* `pw3` as GATES, "no key operation runs on the admin status" had no converse
\* and a user status opening the admin surface was unfalsifiable.
AdminOpGuard(a) ==
    IF BugUserStatusOpensAdmin
      THEN (IF a = Piv THEN held["pivMgm"] \/ held["pivPin"]
                       ELSE held["pw3"] \/ held["pw1"] \/ held["pw2"])
      ELSE (IF a = Piv THEN held["pivMgm"] ELSE held["pw3"])
AdminOpPolicy(a) ==
    IF BugAdminPolicyIgnoresApplet THEN held["pw3"]
    ELSE IF a = Piv THEN held["pivMgm"] ELSE held["pw3"]

AdminOp(a) ==
    /\ sel = a
    /\ a \in {Piv, Pgp}
    /\ AdminOpGuard(a)
    /\ viol' = IF AdminOpPolicy(a) THEN viol
                                   ELSE viol \cup {"NoKeyOpOnTheAdminStatus"}
    /\ UNCHANGED << sel, held, fresh, pfresh, oneShotSig, psig, oathCodeSet,
                    refused >>

\* A private-key GENERAL AUTHENTICATE at a PIN-policy-ALWAYS slot: `pin_satisfied`
\* is `has_pin && pin_fresh` there, and the operation SPENDS the freshness
\* (crates/cfbk-piv/src/auth.rs::spend_pin[// is_key…self.sess.pin_fresh = false;]) so one VERIFY buys one signature. The
\* management-key status opens nothing here -- it is the admin surface's.
PivKeyOpGuard  == IF BugPinFreshNotSpent THEN held["pivPin"]
                                         ELSE held["pivPin"] /\ fresh
PivKeyOp ==
    /\ sel = Piv
    /\ PivKeyOpGuard
    /\ viol' = viol
    /\ fresh' = IF BugPinFreshNotSpent THEN fresh ELSE FALSE
    /\ pfresh' = FALSE
    /\ UNCHANGED << sel, held, oneShotSig, psig, oathCodeSet, refused >>

(***************************************************************************)
(* The events that end a session from OUTSIDE any applet.                   *)
(***************************************************************************)

\* SCardDisconnect(SCARD_RESET_CARD) / CCID_POWER_OFF / CCID_POWER_ON:
\* `Dispatcher::reset_card` deselects, which drops the selected applet's
\* security status (crates/cfbk-device/src/ccid.rs::reset_card[// Drop the selected applet…self.disp.reset_card],
\* crates/cfbk-sdk/src/applet.rs[fn reset_card…}]). This is the one the `cross_applet`
\* fuzz target already watches, one layer down.
\* Its own trailing UNCHANGED named `psig` while the ELSE branch assigned it, so
\* `psig' = FALSE /\ psig' = psig` pinned the whole action to a no-op wherever
\* PW1 stood verified under the one-shot status: a card reset taken from that
\* state was not modelled at all, and the MUTANT was enabled where the shipped
\* tree was not. 336 firings, no new distinct states -- the same shape as the
\* precedence trap, and `tla-lint.py` is what now finds both.
CardReset ==
    /\ IF BugCardResetKeepsStatus
         THEN /\ UNCHANGED << held, fresh, psig >>
         ELSE /\ held' = AllCleared
              /\ fresh' = FALSE
              /\ psig' = FALSE
    /\ pfresh' = IF BugCardResetKeepsStatus THEN pfresh ELSE FALSE
    /\ sel' = NoApplet
    /\ UNCHANGED << oneShotSig, oathCodeSet, refused, viol >>  \* a flash DO

\* A power cycle or a host-requested warm reset rebuilds every struct from
\* `new()`, so nothing in this module survives either. FIDO's clientPIN soft
\* lock is the only thing that rides a warm reset, and it belongs to the other
\* module (firmware/src/pin_lock.rs[// PinLock…// reboot to restart]).
\* `psig` goes with `held["pw1"]`, here and in FactoryWipe. A ghost left standing
\* over a cleared status can only make the Policy that reads it EASIER to
\* satisfy, which is the direction that hides a violation rather than inventing
\* one -- masked today because every writer of `held["pw1"] = TRUE` writes `psig`
\* too, and that is an argument rather than a guarantee.
PowerCycle ==
    /\ sel' = NoApplet
    /\ held' = AllCleared
    /\ fresh' = FALSE
    /\ pfresh' = FALSE
    /\ psig' = FALSE
    /\ refused' = NoRef
    /\ UNCHANGED << oneShotSig, oathCodeSet, viol >>

\* `authenticatorReset` is FIDO's and reaches none of these: `is_fido_fid` is an
\* explicit enumeration plus four credential ranges precisely because the applets
\* interleave in the 0x10xx band, and 0x10A0 inside it is OATH's EF_OTP_PIN
\* rather than OpenPGP's (crates/cfbk-fido/src/reset.rs::is_fido_fid[// file plus…}]). Modelled as a
\* step that changes nothing, so a mutant that made it reach would be visible.
FidoReset == UNCHANGED vars

\* `Fs::factory_wipe` (crates/cfbk-fs/src/fs.rs::factory_wipe[// PIN-bound at rest…return Err(Error::MemoryFatal)]) is FLASH-only: it never
\* sees an applet, so every in-RAM status here stands over freshly-defaulted
\* verifiers until the reboot its one caller queues immediately after
\* (crates/cfbk-display/src/pin.rs::run_factory_reset[render_erasing…gates_wiped_last, )]).
\* Modelled as the wipe AND its reboot in one step, which is what makes the
\* window unobservable -- and that is exactly the assumption to attack if anyone
\* ever separates them.
FactoryWipe ==
    /\ sel' = NoApplet
    /\ held' = [r \in Refs |-> r = "oathCode"
                                 \/ (BugWipeWithoutItsReboot /\ held[r])]
    /\ fresh' = FALSE
    /\ pfresh' = FALSE
    /\ psig' = FALSE
    /\ oathCodeSet' = FALSE
    /\ refused' = NoRef
    /\ UNCHANGED << oneShotSig, viol >>

Next ==
    \/ \E a \in Applets : Reselect(a)
    \/ \E a \in Applets : SelectOther(a)
    \/ \E ok \in BOOLEAN : PivVerify(ok)
    \/ \E ok \in BOOLEAN : PivMgmAuth(ok)
    \/ PivChangeRefused \/ PivKeyOp
    \/ \E r \in {"pw1", "pw2", "pw3"}, ok \in BOOLEAN : PgpVerify(r, ok)
    \/ \E r \in {"pw1", "pw2", "pw3"} : PgpChangeRefused(r)
    \/ \E r \in {"pw1", "pw2"} : PgpKeyOp(r)
    \/ \E r \in {"pw1", "pw2"} : PgpKeyOpRefused(r)
    \/ \E ok \in BOOLEAN : OathVerifyOtpPin(ok)
    \/ OathChangeRefused \/ OathValidateRefused \/ OathValidateOk \/ OathSetCode
    \/ OathRemoveCode
    \/ \E a \in {Piv, Pgp} : AdminOp(a)
    \/ \E v \in BOOLEAN : PgpSetPwStatus(v)
    \/ CardReset \/ PowerCycle \/ FidoReset \/ FactoryWipe

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* THE INVARIANTS.                                                          *)
(***************************************************************************)

\* THE SEAM ITSELF, and it reads straight out of the state: an applet holds a
\* security status only while it is the SELECTED applet. Selecting another AID
\* runs the previous applet's `deselect`, and a card reset selects nothing at
\* all, so no status may outlive the selection that bought it.
\*
\* `oathCode` is exempt while no access code is provisioned, because OATH is
\* default-OPEN there (crates/cfbk-oath/src/lib.rs::new[presence,…validated: true,]) -- an unlocked
\* code-less applet is not a status anybody authenticated for.
NoStatusOutsideItsSelection ==
    \A r \in Refs :
        (held[r] /\ ~(   r = "oathCode" /\ ~oathCodeSet
                      /\ ~BugCodelessOathIsAStatus)) => sel = RefOwner(r)

\* A reference whose authentication was just REFUSED is not authenticated.
\*
\* This is a ghost (`refused`) and it has to be: "an attempt was refused" is a
\* step, not a state. Its writers are exactly the six authentication actions --
\* PivVerify, PivMgmAuth, PgpVerify, PgpChangeRefused, OathVerifyOtpPin,
\* OathChangeRefused -- plus PowerCycle and FactoryWipe, which retire it. Two
\* actions deliberately do NOT write it and that is the whole content of this
\* invariant: PivChangeRefused, because SP 800-73-4 and a measured YubiKey both
\* keep the status through a refused CHANGE REFERENCE DATA, and
\* OathValidateRefused, because the access code has no retry counter for a
\* refusal to protect. So there is NO single cross-applet rule here -- three
\* applets, three rules, each settled by a different authority -- and writing one
\* would have made the shipped tree red for two deliberate reasons.
\* The ghost half exists because "a refusal granted access" is a step, and its
\* writers are exactly OathValidateRefused -- the one action the `refused` ghost
\* cannot cover, since nothing ever names "oathCode" as refused.
NoStatusAfterARefusedAuth ==
    /\ "NoStatusAfterARefusedAuth" \notin viol
    /\ (refused # NoRef) => ~held[refused]

\* No key operation runs on a status its own specification does not name. The
\* admin references -- OpenPGP's PW3 and PIV's 9B management key -- gate the
\* administrative surface and nothing else; PIV's PIN-policy-ALWAYS slots need
\* the UNSPENT half of the PIN status, so one VERIFY buys one operation.
\*
\* The first clause's writers are PgpKeyOp, PgpSetPwStatus and AdminOp. The two
\* structural clauses compare implementation state with independent requirement
\* state, so the spend mutants cannot repair the property they are meant to break.
NoKeyOpOnTheAdminStatus ==
    /\ "NoKeyOpOnTheAdminStatus" \notin viol
    /\ fresh = pfresh
    /\ (sel = Pgp /\ oneShotSig) => (held["pw1"] = psig)

\* THE OTHER HALF OF THE REFUSAL RULE, and it points the opposite way: two
\* refusals must cost NOTHING, and each is settled by its own authority rather
\* than by a cross-applet principle. PIV's CHANGE REFERENCE DATA takes no
\* `&mut Session` at all (crates/cfbk-piv/src/lib.rs[// shall be decremented…// change_pin]) -- SP 800-73-4 pt2
\* 3.2.2/3.2.3, plus a measured YubiKey 5.7.4. OATH's access-code VALIDATE keeps
\* the standing unlock (crates/cfbk-oath/src/lib.rs::cmd_validate[// states left…proof) { return Sw::WRONG_DATA;]), because a MAC
\* challenge-response has no retry counter for a refusal to protect.
\*
\* So THREE APPLETS KEEP THREE RULES and no single one can be written: OpenPGP's
\* refused CHANGE clears the addressed reference, OATH's OTP-PIN CHANGE drops
\* both flags, and these two keep everything. That is the honest answer, and
\* what makes it a property rather than a paragraph is that both exemptions are
\* now falsifiable in the direction they actually go.
\*
\* Ghost, two writers: PivChangeRefused and OathValidateRefused.
ExemptRefusalPreservesStatus == "ExemptRefusalPreservesStatus" \notin viol

\* A CONFORMANCE claim, not a security one, and it is labelled as such because
\* it points the other way from the three above: 637ed98 WIDENED the
\* authentication window, so no safety invariant here can see it. SP 800-73-4
\* pt2 3.1.1 makes it a `shall` ("the PIV AID or the right-truncated version
\* thereof" leaves all security status indicators unchanged), OpenPGP 3.4.1 4.2
\* says access status holds until a select to a DIFFERENT DF, and a YubiKey
\* 5.7.4 kept all of it on both applets, a 5.8.0 OATH's VALIDATE. Without this
\* the switch rebuilding the pre-637ed98 tree would be a mutant nothing catches.
\*
\* Ghost, one writer: Reselect. OATH's OTP PIN is exempt in the writer, not here,
\* because its exemption is a property of that applet and not of the rule.
ReselectPreservesAccessStatus == "ReselectPreservesAccessStatus" \notin viol

\* THE REPAIR OF A RECORDED HOLE. Removing the access code (`73 00`) is a
\* code-set mutation and needs the validated status the code bought
\* (crates/cfbk-oath/src/lib.rs::cmd_set_code[if !self.validated…}]) -- but an unauthenticated removal is
\* DEFINITIONALLY invisible to NoStatusOutsideItsSelection: its oathCode
\* exemption fires exactly when ~oathCodeSet, and the removal itself sets that.
\* No state the violation produces can trip a state predicate, so the rule
\* lives at the step, as its own recorder. Ghost, one writer: OathRemoveCode.
AccessCodeRemovalNeedsTheCode == "AccessCodeRemovalNeedsTheCode" \notin viol

=============================================================================
