<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# cfb-Key models

**cfb-Key is not formally verified.** A green model check applies to the
states, transitions and bounds of its configuration. Compare the
[proof bounds](../docs/assurance-bounds.md), [platform assumptions](../assurance/platform.toml)
and [build scope](../assurance/configurations.toml) before using a result.

## Where to start

| Question | Model | Implementation |
|---|---|---|
| Authorization, PIN state, presence, reset | [Security state](CfbKeySecurityState.tla) | FIDO, display and device worker |
| Selection and authentication across applets | [Applet seams](CfbKeyAppletSeams.tla) | PIV, OpenPGP and OATH |
| Torn writes and cache coherence | [Store](CfbKeyStore.tla) | `cfbk-fs` |
| Verification and recovery budgets | [Retry lattice](CfbKeyRetryLattice.tla) | PIV and OpenPGP |
| Slot policy, key changes, access codes and OTP replay | [Applet policies](CfbKeyAppletPolicies.tla) | Applet crates |
| Application enablement and recovery | [Admin surface](CfbKeyAdminSurface.tla) | Administrative commands |
| What a press confirms | [Trusted display](CfbKeyTrustedDisplay.tla) | Display ceremony |
| Scrub state and the soft lock across reset | [Boot hardening](CfbKeyBootHardening.tla) | Firmware boot path |
| Channel isolation, sequencing and lengths | [Transport](CfbKeyTransport.tla) | CTAPHID reassembly |

Follow a property from its [threat](../docs/threat-model.md) through
[the registry](../assurance/properties.toml) to its [evidence](../assurance/README.md).
The [token pilot](../docs/token-refinement.md) covers the abstract machine,
its projection and transition export. For persistent state see
[reset refinement](../docs/reset-refinement.md) and [store refinement](../docs/store-refinement.md).

## Running it

From the repository root, enter the pinned shell with `nix develop`.
The runner generates configurations and both replay modules in a private
directory. It keeps logs in `formal/out/` and removes the workspace on exit.

```sh
./formal/run-tlc.sh --tiers
./formal/run-tlc.sh Shipped.cfg
./formal/run-tlc.sh safety
./formal/run-tlc.sh liveness
./formal/run-tlc.sh all
python3 formal/tla-lint.py
```

To inspect the generated files, pass an empty output directory to
`./formal/gen-configs.sh`, for example `./formal/gen-configs.sh target/tlc-configs`. `TokenExport.cfg` is the hand-written
configuration for the token relation export. Keep the two JSONL sessions
under `formal/traces/` as the sources of the replay data.

Each tier in [runs.toml](runs.toml) records the base commit and SHA-256 of the
prepared inputs. The capture and every configuration log must agree on both.
Keep the source diff for runs with local edits. After a rebase, verify the
same inputs against the original snapshot before updating `commit` to the
equivalent revision. Preserve the original log ID in `capture_base`.

Check expected verdicts and state minima in [floors.txt](floors.txt).
[scopes.txt](scopes.txt) records minimum domains. The [model guide](../docs/formal.md)
explains how to record complete tiers. A RED negative control must
exhibit the intended defect. An unexpected invariant, timeout or tool
failure cannot count as success.

## Interpreting a result

- **Safety.** The flash claims apply at quiescent states. `PowerCut`
  returns the operation to idle, so an inconsistent state that survives
  interruption is in scope. The model omits some interleavings. Review the
  [abstractions](../assurance/abstractions.toml) for each restriction.
- **Liveness.** Progress depends on the worker advancing, a wait timing
  out, a cursor expiring and local ceremonies ending. No assumption
  forces a press, a host cancellation, a power cycle or a replug.
- **Phase 4 trace validation.** [TraceSecurity](TraceSecurity.tla) and
  [TraceSeams](TraceSeams.tla) replay [emulator recordings](traces/).
  [TraceSeamsBad](TraceSeamsBad.tla) must reject the deliberately invalid
  session. Replaying a refusal as a stutter can hide its outcome. Compare
  the event observations before claiming a branch was exercised. In the
  recorded security session, `builtin_uv` is false at every boundary.
  Testing the enabled arm requires another session.
- **Induction probes.** `INIT IndInv` starts with all states admitted by
  the candidate invariant. A successor outside it refutes inductiveness.
  Check reachability from `Init` separately. The boot probe combines
  re-key and re-arm. Splitting them admits an additional window.
  The store probe needs `CacheHonest` to connect an absent cache entry
  to the metadata it describes.
- **Code evidence.** The [mutation register](comutants.toml) records
  expectations and patch targets. The [evidence vector](../docs/assurance-vector.md)
  shows the expected outcomes. Save the output of a full
  `python scripts/checks/comutate.py run` for the measured results.
  The earlier measurement is available in the repository history with
  `git show ce808ca9:formal/README.md` under `phase2-comutants`.

## Implementation notes

<details>
<summary>Security invariants and Rust owners</summary>

| Invariant | What it asserts here | The Rust construct that owns it |
|---|---|---|
| `NoAuthorizationBypass` | No protected operation completes without the live authorization its own gate requires | `crates/cfbk-fido/src/`: `getassertion.rs::enforce_pin[!ctx.state.verify_token…rp_id_hash != *rp_id_hash]` · `makecredential.rs::enforce_pin[!ctx.state.verify_token…!ctx.state.user_verified()]` · `config.rs::authenticator_config[verify_token…PERM_ACFG == 0 {]` · `credmgmt.rs::verify_cm_token[!state.verify_token(proto, payload, param) || state.paut.permissions & PERM_CM]` · retry ladder `clientpin.rs::spend_and_verify_pin_hash[fn spend_and_verify_pin_hash…Ok(()) }]` · soft lock `state.rs[struct PinLock…}]` + `crates/cfbk-device/src/ctap.rs::new[let boot…boot.lock]` · reset window `reset.rs::in_reset_window[// RESET_WINDOW_MS…}]` · walk owner `state.rs[// leg of the RP…self.channel == channel && self.cred_counter <= self.cred_total]`, `credmgmt.rs::enumerate_rps[may_walk_rps]` |
| `NoCrossTransportTouchConsumption` | A presence decision produced for one transport is never applied to another — neither a confirm nor a cancel | `crates/cfbk-device/src/presence.rs`: `Arbiter::pending_for` · `::request_cancel` / `::cancel_otp_wait` (the scope guards) · `ButtonWait::wait` (the `spent` latch). `firmware/src/presence.rs` keeps only the board half. **The stale-cancel drop that carries this property is the one at the wait's ENTRY.** The exit clear cannot substitute for it — a cancel latched by a dispatch that never entered `wait` is never seen by the exit — see "The cancel that no wait was open for" |
| `NoTokenAfterInvalidation` | A grant invalidated by a PIN change, PIN set, reset, `stopUsingPinUvAuthToken` or power cycle never authorizes again | `crates/cfbk-fido/src/`: `state.rs::reset_pin_uv_auth_token[// random token…}]` (`reset_pin_uv_auth_token`) · `state.rs::stop_using_token[// state, permissions…}]` (`stop_using_token`) · `state.rs::expire_stale_token[// usage timer…}]` (`expire_stale_token`) · `clientpin.rs::change_pin[// power cut…needs_power_cycle]` · `seed.rs[fn clear_ppuat…}]` (`clear_ppuat`) |
| `NoAccessibleSecretWithoutGate` | No live secret is reachable while the gate record that protects it is gone | `crates/cfbk-fido/src/`: `reset.rs[// The FIDO records…EF_BACKUP_SEALED ) }]` (`is_fido_gate_fid`) · `reset.rs::wipe[// Two phases…sweep(ctx, is_fido_gate_fid)]` (phase order) · `credmgmt.rs::authorized_by_ppuat[// Whether the MAC…load_ppuat]` (`authorized_by_ppuat`) · `clientpin.rs::set_pin[// No PIN…let res]`, `clientpin.rs::write_pin_verifier[if fid == EF_PIN…}]` |
| `NoUnmanageableCredential` | Every live credential is reachable by the management surface (its `EF_RP` entry exists) | `crates/cfbk-fido/src/`: `credential.rs::credential_store[// leaves an RP…Ok(()) }]` (registration write order) · `credmgmt.rs[// Locate the resident…ok_or(CtapError::NotAllowed)?; fs.put(EF_RP + j, record)]` (`delete_credential` / `decrement_rp`) · `passkeys.rs[fn for_each_rp…}]` (`for_each_rp`, the `EF_RP` walk the display lists from) |
| `ResetNeverWeakensSurvivingState` | No prefix of an `authenticatorReset` — torn or complete — leaves a surviving usable secret whose gate has already gone, where "surviving" counts the RAM copy of the seed as well as the flash record | `crates/cfbk-fido/src/`: `reset.rs[fn reset…refused) }]` (`reset` and its flash half `wipe`: session then seed then two phases) · `reset.rs::wipe[// load_keydev…ctx.state.reset();]` (`ctx.state.reset()` ahead of every flash write) · `reset.rs::sweep[// fid matching…}]` (`sweep`, and the `Err` at `crates/cfbk-fido/src/reset.rs::sweep[return if complete {…CtapError::Other) };]` that leaves the device running) · `reset.rs[// The FIDO records…EF_BACKUP_SEALED ) }]` (`is_fido_gate_fid`, incl. `EF_BACKUP_SEALED`) · `reset.rs::survives_factory_reset[// survives an on-device…EF_PQ_ATT_CERT]` (`survives_factory_reset`) · `crates/cfbk-fido/src/lib.rs[fn load_keydev…}]` (`Ctx::load_keydev`, the RAM copy that wins) · `state.rs::reset[fn reset…channel; }]` (`FidoState::reset`, what drops it). Shipped twin for its third clause: `reset_tests.rs::a_torn_reset_never_unseals_a_surviving_seed` |

**SeedReachable restatement.** In the shipped model `ram => store.seed`
holds. Including the RAM copy in `SeedReachable` therefore leaves the
reachable state set unchanged. `RamNeverOutlivesFlashSeed` checks this
premise. A second reset path such as `Fs::factory_wipe` could make the
RAM copy relevant if the wipe and reboot were separated. `KeepSurv` tracks the original seed across flash deletion.
`NoLiveTokenWithoutPinRecord` checks the other structural premise.

A missing `EF_BACKUP_SEALED` permits export. Removing an existing marker
while its seed survives can reopen the export window. Checking the marker
requires comparing the pre-reset and post-reset states.

The reset clauses need separate counterexamples. These are the outcomes
of the clause-by-clause experiment at the liveness bounds. The parent
invariant alone can fail on the backup clause before either of the
other two is reached.

| | `BugResetGatesFirst` | `BugBackupSealedNotAGate` | `BugStateResetAfterWipe` | `BugSeedDoesNotLead` |
|---|---|---|---|---|
| `ResetKeepsThePinGate` | RED | GREEN | GREEN | GREEN |
| `ResetKeepsTheAlwaysUvGate` | RED | GREEN | GREEN | GREEN |
| `ResetKeepsTheBackupSeal` | RED | RED | RED | GREEN |

The historical controls reproduce two torn-reset failures. A credential
could remain without its RP index, or a persistent grant could remain
without its PIN. Use `Historical_E76.cfg` and `Historical_E77.cfg` to
check the counterexamples against the corresponding model variants.

</details>

<details>
<summary>Mutation switches and their implementation sites</summary>

Each isolated configuration checks its named target. The companion
pairs declared in [gen-configs.sh](gen-configs.sh) make the target
reachable when a second guard independently prevents the defect.

| Switch | Changed behavior or implementation site | Target |
|---|---|---|
| `BugResetGatesFirst` | `reset.rs::wipe[is_fido_fid…sweep]` phase order | `ResetNeverWeakensSurvivingState` |
| `BugBackupSealedNotAGate` | `reset.rs[// gate of the same shape…EF_BACKUP_SEALED )]` — `EF_BACKUP_SEALED` back in phase 1 (audit run-36) | `ResetNeverWeakensSurvivingState` |
| `BugCredBeforeRp` | `credential.rs::credential_store[// leaves an RP…Ok(()) }]` write order | `NoUnmanageableCredential` |
| `BugDeleteRpBeforeCred` | `credmgmt.rs::delete_credential[ctx.fs .delete…rp_id_hash]` — `decrement_rp` ahead of the `EF_CRED` delete | `NoUnmanageableCredential` |
| `BugTokenSurvivesPinChange` | `clientpin.rs::change_pin[ctx.state.reset_pin_uv_auth_token]` | `NoTokenAfterInvalidation` |
| `BugSetPinKeepsPpuat` | `clientpin.rs::set_pin[// No PIN…let res]` | `NoTokenAfterInvalidation` |
| `BugChangePinKeepsPpuat` | `clientpin.rs::change_pin[// power cut…let res]` | `NoTokenAfterInvalidation` |
| `BugStopUsingKeepsPerms` | `state.rs::stop_using_token[self.paut.in_use = false;…self.paut.permissions = 0;]` zeroing perms | `NoTokenAfterInvalidation` |
| `BugNoConsumeAfterUp` | `state.rs::consume_after_user_presence[// The CTAP…}]` (GHSA-wqjm-653g-hgw3) | `NoAuthorizationBypass` |
| `BugUnscopedCancel` | `Arbiter::request_cancel`'s scope check | `NoCrossTransportTouchConsumption` |
| `BugTouchNotSpent` | `ButtonWait::wait`'s `spent` latch | `NoCrossTransportTouchConsumption` |
| `BugSoftLockLostOnWarmReset` | `ctap.rs::new[boot.lock]` `PinLock` carry | `NoAuthorizationBypass` |
| `BugWarmResetReopensWindow` | `reset.rs::in_reset_window[now_ms]` `!warm_boot` | `NoAuthorizationBypass` |
| `BugCmWalkIgnoresChannel` | `state.rs[fn may_walk_rps]` channel equality | `NoAuthorizationBypass` |
| `BugSeedDoesNotLead` | `reset.rs::wipe[// seed leads…}]` / `fs.rs`'s `first` — the pre-0x08BF wipe | `NoUnmanageableCredential` |
| `BugWrongPinKeepsToken` | `clientpin.rs::spend_and_verify_pin_hash[reset_pin_uv_auth_token]` — the pre-E38 tree, a mismatch that keeps the token | `NoTokenAfterInvalidation` |
| `BugConsumeKeepsMcGa` | `state.rs::consume_after_user_presence[// authenticatorConfig…self.paut.user_verified = false;]` — a §6.5.5.7 triad narrowed to the config permissions | `NoAuthorizationBypass` |
| `BugNoDropStaleCancelAtEntry` | the shared dispatch-scope clear (`crates/cfbk-device/src/presence.rs[fn set_wait_scope…}]`) | `NoCrossTransportTouchConsumption` |
| `BugStateResetAfterWipe` | `reset.rs::wipe[// load_keydev…ctx.state.reset();]` — `ctx.state.reset()` moved back behind the flash work, which is the regression E76's own review caught | `ResetNeverWeakensSurvivingState` |
| `BugPanelCancelable` | the panel half of `request_cancel`'s scope test (`crates/cfbk-device/src/presence.rs[fn request_cancel…}]`) — E45's ruling | `NoCrossTransportTouchConsumption` |
| `BugHostPreemptsLocalWait` | the button's owner, at **all four** `*Start` sites — the name is the case it was found on, a host command opening a wait over a live on-panel ceremony | `NoAuthorizationBypass` |
| `BugLocalPinIgnoresBudget` | the pad honouring the exhausted `EF_PIN` counter (`crates/cfbk-display/src/gates.rs::local_pin_gate[device_pin_retries_left…pin_retries_left(&mut fs), };]`) | `NoAuthorizationBypass` |
| `BugPpuatIsAGate` | `eab4b5c` — `EF_PAUTHTOKEN` back in the deferred phase, where a torn wipe strands a grant with no PIN | `NoAccessibleSecretWithoutGate` |
| `BugPinWriteBeforeRevoke` | `clientpin.rs::set_pin[// No PIN…let res]` / `crates/cfbk-fido/src/clientpin.rs::change_pin[// power cut…let res]` — the new verifier landing before the persistent grant is revoked, at both PIN flows | `NoTokenAfterInvalidation` |
| `BugUnscopedOtpCancel` | `cancel_otp_wait`'s own scope test (`crates/cfbk-device/src/presence.rs::cancel_otp_wait[// command reads…}]`) — the second writer of the same cancel flag | `NoCrossTransportTouchConsumption` |
| `BugLocalPinKeepsToken` | `ends_host_token` (`crates/cfbk-display/src/gates.rs::local_pin_gate[Secret…is_some_and]`) — E66, the panel's PIN pad as a fourth door | `NoTokenAfterInvalidation` |
| `BugSetPinOverExisting` | `clientpin.rs::set_pin[EF_PIN…}]` — setPIN refusing to overwrite a live PIN | `NoAuthorizationBypass` |
| `BugAssertWedgesOnTimeout` | only a confirm completes a getAssertion | `EveryOpQuiesces` |
| `BugWaitScopeNotCleared` | `worker.rs::handle_transport[SCOPE_NONE]` `set_wait_scope(SCOPE_NONE)` | `EveryWaitReleases` |
| `BugWalkNeverExpires` | `state.rs::expire_stale_sequences[fn expire_stale_sequences…lba.reset(); }]` `expire_stale_sequences` | `EveryWalkCloses` |

</details>

<details>
<summary>What a refused authentication costs</summary>

| Command | What a refusal costs | The authority | The mutant |
|---|---|---|---|
| PIV `VERIFY` | `has_pin` **and** `pin_fresh` (`crates/cfbk-piv/src/lib.rs[fn set_pin…}]` is the only writer of either) | the applet's own session discipline | `NoStatusAfterARefusedAuth` |
| PIV `CHANGE REFERENCE DATA` / `RESET RETRY COUNTER` | **nothing** — it takes no `&mut Session` at all (`crates/cfbk-piv/src/lib.rs[// shall be decremented…// change_pin]`) | SP 800-73-4 pt 2 §3.2.2/§3.2.3, plus a measured YubiKey 5.7.4 | `BugPivChangeResetsStatus` |
| OpenPGP `VERIFY` / `CHANGE` | exactly the **addressed** reference, keyed on the FID compared rather than on P2 (`crates/cfbk-openpgp/src/pin.rs::clear_access_status[// CfbKeyAppletSeams!NoStatusAfterARefusedAuth…has_pw3 = false; }]`, `crates/cfbk-openpgp/src/pin.rs::check_pin[// clears exactly…// admin surface]`) | OpenPGP 3.4.1, and the `RESET RETRY COUNTER` case that compares `EF_RC` while passing `p2 = 0x81` | `NoStatusAfterARefusedAuth` |
| OATH OTP-PIN `CHANGE` | **both** flags (`crates/cfbk-oath/src/lib.rs::cmd_change_otp_pin[self.validated = false;…self.otp_pin_verified = false;]`) | `aa47867` — before it the whole retry budget could be burned through the door that did not close | `BugFailedChangeKeepsStatus` |
| OATH access-code `VALIDATE` | **nothing** — the standing unlock survives (`crates/cfbk-oath/src/lib.rs::cmd_validate[// states left…proof) { return Sw::WRONG_DATA;]`) | a MAC challenge-response has no retry counter for a refusal to protect; a YubiKey 5.7.4 measured keeping it from a genuinely locked applet | `BugRefusedValidateDropsUnlock` |

The third module, `CfbKeyStore`, distinguishes a failed read from a
missing record. The fourth module, `CfbKeyRetryLattice`, checks that a
wrong attempt costs one try and that a zero budget refuses verification.
Only an authorized recovery reference can replenish a blocked budget.

</details>

<details>
<summary>Fairness audit</summary>

Weak fairness of a disjunction allows any enabled branch to discharge
the obligation. `OpAdvancesIsOneActivity` checks that every enabled
`OpAdvances` branch belongs to the single operation in flight. Keeping
`LocalCeremonyEnds` separate prevents an unrelated operation from
satisfying the panel's progress condition.

| Conjunct | Shape | What owes it in the firmware | Verdict |
|---|---|---|---|
| `WF_vars(OpAdvances)` | Operation steps | the synchronous worker: one `Exchange` at a time, under a lock, dispatch runs to completion (`worker.rs::handle_transport[// CTAPHID…EXCHANGE.lock()]`) | sound **because** every disjunct is gated on `op.kind` while `Idle` gates every `*Start` — now asserted, not argued |
| `WF_vars(TouchTimeout)` | one action | the wait's own timeout (`crates/cfbk-device/src/presence.rs::wait[if board.now_us().wrapping_sub(start) >= timeout_us…break Outcome::Timeout;]`) | sound |
| `WF_vars(WalkExpires)` | one action | `expire_stale_sequences` (`state.rs::expire_stale_sequences[fn expire_stale_sequences…lba.reset(); }]`) | sound |
| `WF_vars(LocalCeremonyEnds)` | one action | the ceremony's own dispatch puts `WAIT_SCOPE` back (`worker.rs::handle_transport[// wait started…SCOPE_NONE]`) | sound — the E160 repair |

`ResetAborts` is never the only enabled reset step. Both sweep actions
can advance when the abort is available. The fairness condition therefore
does not require an abort. One abort path is an incomplete key scan
(`reset.rs::sweep[return if complete {…CtapError::Other) };]`).

</details>

<details>
<summary>Source references by topic</summary>

Use these references to review individual transitions. Each points to
a named Rust item or a delimited clause within it. For the scope of each
abstraction see [the source ledger](../assurance/abstractions.toml).
The [crate ledger](../assurance/crates.toml) explains which parts of the
workspace each claim covers.

**CTAPHID lengths, flash scans, cache and metadata updates**

- `ctaphid.rs::feed[let bcnt]`
- `ctaphid.rs::feed[if bcnt > CTAP_MAX_MESSAGE]`
- `fs.rs::mark_present[self.decided]`
- `fs.rs::scan[decided[i]]`
- `fs.rs::scan[// owner of the truncated-scan]`
- `fs.rs::scan[if !dynamic.contains(&fid)]`
- `fs.rs::try_has_data[try_size]`
- `fs.rs::factory_wipe[batch.len()]`
- `fs.rs::delete[retain]`
- `fs.rs::meta_delete[// FAILED]`
- `fs.rs::meta_delete[None if self.storage.last_error()]`
- `fs.rs::meta_add_reserve[known_absent]`

**Boot scrub and applet deselection**

- `crates/cfbk-fs/src/lib.rs::request_rescrub[fs.delete]`
- `crates/cfbk-oath/src/lib.rs::deselect[*validated = false;]`
- `crates/cfbk-piv/src/lib.rs::deselect[self.sess.reset();]`

**PIN verification, token issuance and budget spending**

- `crates/cfbk-sdk/src/applet.rs::process[let reselect]`
- `clientpin.rs[const NEW_PIN_ENC_MAX]`
- `clientpin.rs::get_pin_token[req.rp_id.is_some()]`
- `clientpin.rs::get_pin_token[PERM_GA]`
- `clientpin.rs::spend_and_verify_pin_hash[if !matched && ctx.dev.otp_key.is_some()]`
- `clientpin.rs::new_pin_enc_gate[AES_BLOCK]`
- `clientpin.rs::change_pin[if !PIN_HASH_ENC_LENGTHS.contains(&pin_hash_enc.len())…}]`
- `clientpin.rs::change_pin[if !PIN_HASH_ENC_LENGTHS.contains]`
- `clientpin.rs::change_pin[let macd = macd…}]`
- `crates/cfbk-piv/src/lib.rs::check_ref[&& ct_eq(]`

**Retry counters, reset sweeps and the display reset path**

- `crates/cfbk-fido/src/reset.rs::sweep[keys.len()]`
- `crates/cfbk-openpgp/src/pin.rs::check_pin[n >= 3 && rec[0] != 0]`
- `crates/cfbk-openpgp/src/pin.rs::check_pin[if idx < n && pw.get(idx) == Some(&0)]`
- `crates/cfbk-openpgp/src/pin.rs::reset_retry[rc_rec[0] as usize]`
- `crates/cfbk-fido/src/reset.rs::sweep[if deleted > RESET_MAX_DELETES]`
- `crates/cfbk-openpgp/src/terminate.rs::sweep[let mut deleted = 0u32;]`
- `crates/cfbk-oath/src/lib.rs::sweep[if deleted > RESET_MAX_DELETES]`
- `crates/cfbk-piv/src/files.rs::sweep[if deleted > RESET_MAX_DELETES]`
- `crates/cfbk-openpgp/src/terminate.rs::sweep[if deleted > WIPE_MAX_DELETES]`
- `crates/cfbk-display/src/pin.rs::run_factory_reset[render_erasing….is_ok();]`

**Authorization decisions, wait scopes and administrative writes**

- `getassertion.rs::enforce_pin[!ctx.state.user_verified()]`
- `makecredential.rs::enforce_pin[!ctx.state.user_verified()]`
- `worker.rs::handle_transport[set_wait_scope(match ex.kind]`
- `firmware/src/worker.rs::handle_transport[SCOPE_NONE]`
- `crates/cfbk-openpgp/src/putdata.rs::put_pw_status[fn put_pw_status…SECURITY_STATUS_NOT_SATISFIED; }]`
- `crates/cfbk-openpgp/src/putdata.rs[fn write_authorized…}]`

**Interrupted reset, resident credentials and soft-lock limits**

- `fs.rs::for_each_key[// live key…// pass is O(items)]`
- `credential.rs::credential_store[let total…// scans EF_CRED]`
- `credmgmt.rs::authorize_cm[if authorized_by_ppuat(ctx, proto, payload, param)…}]`
- `state.rs[// UNLOCK…pub keydev_dec:]`
- `vendor.rs::unlock[fn unlock…InvalidParameter]`
- `reset.rs::reset[let unproven = wiped?;…ctx.dev]`
- `reset.rs::wipe[FIDO_SEED_FIDS…sweep(ctx, is_fido_gate_fid)?;]`
- `consts.rs[const MAX_PIN_RETRIES]`
- `consts.rs[const PIN_MISMATCH_LIMIT]`

**Local PIN checks and display ownership**

- `crates/cfbk-device/src/presence.rs[// No host request…const SCOPE_NONE]`
- `firmware/src/worker.rs::handle_otp_hid[// Scope any touch…SCOPE_OTP]`
- `crates/cfbk-display/src/gates.rs[fn local_pin_gate…}]`
- `crates/cfbk-fido/src/clientpin.rs[fn spend_and_verify_local_pin…}]`
- `crates/cfbk-fido/src/clientpin.rs::spend_and_verify_local_pin[// hard block…// opens no faster]`
- `reset.rs::reset[shows_confirm]`
- `firmware/src/presence.rs[// User presence…}]`

**Applet dispatch, selection, authentication and one-shot grants**

- `crates/cfbk-device/src/ccid.rs[struct CcidApplets…enabled_caps: u16,]`
- `crates/cfbk-device/src/ctap.rs::security_trace_snapshot[EF_RP…EF_PIN]`
- `crates/cfbk-sdk/src/applet.rs::process[let found…None => Sw::FILE_NOT_FOUND,]`
- `crates/cfbk-piv/src/lib.rs::reset[fn reset(&mut self) {…}]`
- `crates/cfbk-openpgp/src/pin.rs[fn reset…}]`
- `crates/cfbk-oath/src/lib.rs::deselect[// from whether…*chain = Chain::None;]`
- `crates/cfbk-device/src/ccid.rs::reset_card[// Drop the selected applet…self.disp.reset_card]`
- `crates/cfbk-openpgp/src/pso.rs::try_pso[(0x9E, 0x9A) =>…if !sess.has_pw2]`
- `crates/cfbk-openpgp/src/internalaut.rs::try_internal_aut[// PW3 used…SECURITY_STATUS_NOT_SATISFIED]`
- `crates/cfbk-piv/src/auth.rs::pin_satisfied[// known gated…has_pin, }]`
- `crates/cfbk-piv/src/auth.rs::spend_pin[// is_key…self.sess.pin_fresh = false;]`
- `crates/cfbk-piv/src/lib.rs::select[if !reselect…// PIN]`
- `crates/cfbk-openpgp/src/lib.rs::select[// valid AID…self.reset_session();]`
- `crates/cfbk-oath/src/lib.rs::select[self.validated = !code_set]`
- `crates/cfbk-oath/src/lib.rs::cmd_set_code[if !self.validated…}]`
- `crates/cfbk-oath/src/lib.rs::cmd_set_code[TAG_KEY…MEMORY_FAILURE, };]`
- `crates/cfbk-sdk/src/applet.rs::process[if let Some(c) = self.current…}]`
- `crates/cfbk-openpgp/src/keys.rs::spend_one_shot_pw1[// PW1 valid…sess.has_pw1 = false;]`

**Store consistency and enumeration**

- `fs.rs::delete[let meta…self.storage.remove(fid)?;]`
- `fs.rs::delete[let meta = self.meta_delete…meta]`
- `fs.rs::scan[// un-yielded FID…// full-partition scan]`

**Applet policy, application masks and privileged commands**

- `crates/cfbk-piv/src/auth.rs::pin_satisfied[pin_fresh]`
- `crates/cfbk-sdk/src/applet.rs[fn selectable…}]`
- `crates/cfbk-device/src/ccid.rs::applet_enable_mask[// APPLET_CAPS…}]`
- `crates/cfbk-device/src/ccid.rs::pin_ref_ready[APPLET_CAPS]`
- `crates/cfbk-devconf/src/lib.rs::persist_dev_conf[// MERGE onto the stored record…let m = merged_dev_conf]`
- `crates/cfbk-device/src/ccid.rs[// CfbKeyAdminSurface!AdminSurfaceAlwaysReachable…cfbk_devconf::CAP_PIV,]`
- `crates/cfbk-rescue/src/lib.rs::require_presence[// CfbKeyAdminSurface!PrivilegedOpNeedsPresence…Presence]`

**Confirmation and user intent**

- `crates/cfbk-fido/src/clientpin.rs::needs_confirm[fn needs_confirm…up_collected]`
- `getassertion.rs::get_assertion_inner[// needs_confirm…verified.needs_confirm]`
- `makecredential.rs::make_credential_inner[let ask = verified…needs_confirm]`
- `u2f.rs::u2f_interaction[BUILTIN]`
- `crates/cfbk-display/src/power.rs[fn armed_touch…}]`
- `crates/cfbk-display/src/presence.rs::run_add_passkey[// already down]`
- `crates/cfbk-display/src/presence.rs::confirm_wait[let mut last_num: u16 = 0;…// ever produced]`
- `crates/cfbk-ui/src/lib.rs::hit_confirm[// CfbKeyTrustedDisplay!OnlyAllowConfirms…None }]`

**Boot ordering, rescrubbing and soft-lock carry**

- `crates/cfbk-fs/src/lib.rs[// run: the seal…RearmAttempted(()) }]`
- `crates/cfbk-fs/src/lib.rs::run_at_rest_lap[// EF_HARDENED…return; }]`
- `firmware/src/main.rs::main[if storage_ready…}]`
- `firmware/src/main.rs::main[// fused key…}]`
- `firmware/src/pin_lock.rs[// real power cycle…// reboot to restart]`
- `crates/cfbk-fido/src/state.rs[fn restore_pin_lock…}]`
- `crates/cfbk-fs/src/fs_tests.rs::requesting_a_rescrub_clears_the_hardened_marker[assert!( !fs.has_data(crate::EF_HARDENED)]`
- `crates/cfbk-fs/src/fs_tests.rs::the_at_rest_lap_writes_its_marker_only_after_a_completed_scrub[assert!( !medium.exists(crate::EF_HARDENED)]`
- `crates/cfbk-fido/src/state_tests.rs::pin_lock_round_trips_and_boot_leaves_it_alone[assert_eq!(st.pin_lock().mismatches, 2);]`
- `crates/cfbk-fido/src/state_tests.rs::pin_lock_round_trips_and_boot_leaves_it_alone[st.restore_pin_lock(LOCKED); assert_eq!(st.pin_lock(), LOCKED)]`
- `crates/cfbk-device/src/ctap_tests.rs[#[test] fn a_warm_boot_carries_the_soft_lock_in…}]`

**Transport framing, sequence and length checks**

- `crates/cfbk-usb/src/ctaphid.rs[fn feed…}]`
- `crates/cfbk-usb/src/ctaphid.rs::feed[if cid != self.cid…}]`
- `crates/cfbk-usb/src/ctaphid.rs::feed[if seq != self.seq…}]`
- `crates/cfbk-usb/src/ctaphid.rs::feed[if bcnt > CTAP_MAX_MESSAGE…}]`
- `crates/cfbk-usb/src/ctaphid.rs[fn write_frames…}]`
- `crates/cfbk-usb/src/ctaphid_tests.rs[fn write_frames_abandons_when_host_stalls]`
- `crates/cfbk-usb/src/ctaphid_tests.rs[fn write_frames_writes_every_frame_when_host_drains]`

**Replay observations**

- `makecredential.rs::enforce_pin[// makeCredUvNotRqd…Ok(UvOutcome::NONE)]`
- `makecredential.rs::enforce_pin[let always_uv…// always an advertised option]`
- `credential.rs::credential_store[RECORD_PREFIX…break; }]`

**Induction, failure paths and supporting sites**

- `credmgmt.rs[fn verify_cm_token]`

**Bounds on model state**

- `firmware/src/main.rs::main[// read dies]`
- `tools/emu/src/device.rs::serve[let seeded]`
- `vendor.rs::backup_finalize[fn backup_finalize…map_err]`
- `seed.rs::ensure_seed[if !locked]`
- `config.rs::aut_disable[delete_key…ctx.state.clear_keydev_dec();]`

**Token refinement**

- `clientpin.rs::client_pin[req.subcommand]`

</details>
