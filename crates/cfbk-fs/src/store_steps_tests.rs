// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! `CfbKeyStore`'s PERSISTENT clauses, driven over a real medium.
//!
//! The cache half is `store_refinement_kani.rs`: six one-step obligations at a
//! symbolic FID, over a backend that stores nothing. The persistent half cannot
//! be written that way, for two measured reasons.
//!
//! **It cannot be a per-FID state projection.** That was tried and refuted:
//! spelling the model's persistent clauses as Rust predicates and holding them
//! against `powercut.rs` gives 0 disagreements over the whole domain, because
//! each comes out as the same boolean function as its `*_landed` twin — a copy
//! compared to itself. Two of the four are STEP recorders, the third is CROSS-FID
//! and the fourth forbids an ANSWER rather than a state; none has a per-FID face.
//!
//! **And its clauses over a MEDIUM are out of CBMC's reach.** Both blob
//! obligations time out at 420 s even with `EF_META` aliased under `cfg(kani)`
//! and `META_MAX` shrunk (both re-measured: `CBMC timed out`, 419.9 s and
//! 420.7 s of solving).
//! The two FAULT-SITE obligations do verify, and `store_meta_kani.rs` has taken
//! them — 0.32 s and 0.16 s. They did not move a status: a `FaultBackend` holds
//! no blob, so what they prove is the guard, not the records, and the records are
//! this file's.
//!
//! So: exhaustive enumeration on the host, over the REAL `Fs`, a REAL medium and
//! three FIDs, with the recorders read after every step. Bounded in the same
//! sense a Kani harness is — a length, not a corpus — and the registry keeps
//! these four `MODELLED-ONLY`, because `assurance_gate` reads `BOUNDED` off a
//! Kani harness name and this bridge is not one.

use super::store_assurance::{
    StoreView, VIEW_FIDS, delete_orphaned_metadata, meta_add_lost_a_record,
    meta_delete_false_absent,
};
use super::{Fs, Storage};
use crate::storage::ram::RamStorage;
use cfbk_sdk::error::Result;

/// One persistent step, named after the model action it drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Put(usize),
    Delete(usize),
    MetaAdd(usize),
    MetaDelete(usize),
    /// Not in [`ALPHABET`] — a marker in a printed trail, so a counterexample
    /// from the reboot sweep names the sequence that actually ran.
    Reboot,
}

const ALPHABET: [Step; 12] = [
    Step::Put(0),
    Step::Put(1),
    Step::Put(2),
    Step::Delete(0),
    Step::Delete(1),
    Step::Delete(2),
    Step::MetaAdd(0),
    Step::MetaAdd(1),
    Step::MetaAdd(2),
    Step::MetaDelete(0),
    Step::MetaDelete(1),
    Step::MetaDelete(2),
];

/// Drive one step and read the recorder the model records at THAT action.
///
/// `arm` turns the medium's fault budget on for the STEP and off for the two
/// observations. Reading a view through a dead medium answers `None` for a record
/// that is still on it, and every refused write then looks like a lost record —
/// measured, and it is the reason this parameter exists rather than a comment.
fn drive<S: Storage>(
    fs: &mut Fs<S>,
    step: Step,
    trail: &[Step],
    arm: &mut dyn FnMut(bool),
    live: &mut [usize; 5],
) {
    arm(false);
    let before: StoreView = fs.read_store_view();
    // A fault is armed only for the actions the model gives one, and `Delete`
    // is one of them now: its second disjunct is the EF_META read failing, where
    // the value goes and the record cannot follow it (`fs.rs::delete[let meta]`). `dead` in the
    // first disjunct is still a power CUT and not a medium error — the two are
    // different transitions, which is why the mutant that hides the answer
    // (`BugDeleteHidesFaultedDrop`) targets `NoSilentOrphan` and not the order's
    // own clause. The RAM sweeps drive the clean arm, this arms the faulted one:
    // one injector for every delete would leave the clean arm untested, which is
    // the blindfold shape the G4 review paid for.
    arm(matches!(
        step,
        Step::MetaAdd(_) | Step::MetaDelete(_) | Step::Delete(_)
    ));
    match step {
        Step::Put(i) => {
            let _ = fs.put(VIEW_FIDS[i], b"v");
        }
        Step::Delete(i) => {
            let answered = fs.delete(VIEW_FIDS[i]);
            arm(false);
            let after = fs.read_store_view();
            live[0] += usize::from(before.meta[i]);
            // And a delete of a file that HAD a value, which is the only thing
            // `Step::Put` is in the alphabet for: without it `val` is constant
            // FALSE and the recorder's second conjunct is never exercised in the
            // direction that SUPPRESSES it. Measured — with `put` inert the three
            // clauses stayed green on every other counter.
            live[3] += usize::from(before.val[i]);
            let orphan = delete_orphaned_metadata(&after, i);
            // Both clauses meet in one implication here. A clean delete may not
            // leave a record at all (`NoOrphanedMetadata`); a faulted one may
            // leave one but not ANSWER OK over it (`NoSilentOrphan`). Which arm
            // produced the state is the model's distinction — the host sees only
            // that a record stands over a value that is gone, and what it was
            // told about it.
            assert!(
                !orphan || answered.is_err(),
                "{trail:?} then {step:?} left a record over a gone value and answered Ok"
            );
            live[4] += usize::from(orphan && answered.is_err());
        }
        Step::MetaAdd(i) => {
            let _ = fs.meta_add(VIEW_FIDS[i], b"m");
            arm(false);
            let after = fs.read_store_view();
            live[1] += usize::from((0..VIEW_FIDS.len()).any(|j| j != i && before.meta[j]));
            assert!(
                !meta_add_lost_a_record(&before, &after, i),
                "NoRecordLostToMetaWrite: {trail:?} then {step:?} dropped a bystander's record"
            );
        }
        Step::Reboot => unreachable!("a marker for a printed trail, never driven"),
        Step::MetaDelete(i) => {
            let _ = fs.meta_delete(VIEW_FIDS[i]);
            arm(false);
            let after = fs.read_store_view();
            live[2] += usize::from((0..VIEW_FIDS.len()).any(|j| j != i && before.meta[j]));
            assert!(
                !meta_delete_false_absent(&after),
                "NoFalseMetaAbsent: {trail:?} then {step:?} cached absence over a live record"
            );
        }
    }
}

/// Walk one sequence, reading the recorders after every step.
fn walk<S: Storage>(
    fs: &mut Fs<S>,
    code: u32,
    len: u32,
    arm: &mut dyn FnMut(bool),
    live: &mut [usize; 5],
) -> std::vec::Vec<Step> {
    let n = ALPHABET.len() as u32;
    let mut trail = std::vec::Vec::new();
    let mut rest = code;
    for _ in 0..len {
        let step = ALPHABET[(rest % n) as usize];
        rest /= n;
        drive(fs, step, &trail, arm, live);
        trail.push(step);
    }
    trail
}

const RECORDERS: [&str; 5] = [
    "NoOrphanedMetadata",
    "NoRecordLostToMetaWrite",
    "NoFalseMetaAbsent",
    "NoOrphanedMetadata over a file that had a value",
    "NoSilentOrphan over a drop the medium refused",
];

/// Every recorder must have been READ from a state it could have refused in.
///
/// Without this the sweeps pass while driving nothing: `drive` ignores every
/// `Result`, so making `put` and `meta_add` return `Err` left ~26 000 steps green
/// — a store that never changes never violates anything. This is `kani::cover!`
/// for a host sweep, and it is what would have caught the faulting medium
/// blinding `NoRecordLostToMetaWrite` without needing a mutant to say so.
///
/// `which` because the fifth is not every sweep's to reach: `RamStorage` never
/// fails a read, so `NoSilentOrphan`'s precondition — a record standing over a
/// value the delete removed anyway — belongs to the faulting sweep alone. Naming
/// the indices keeps that a decision rather than a counter nobody noticed staying
/// at zero.
#[track_caller]
fn assert_recorders_were_live(live: [usize; 5], which: &[usize]) {
    for &i in which {
        assert!(
            live[i] > 0,
            "{} was never read from a state it could refuse",
            RECORDERS[i]
        );
    }
}

/// The RAM sweeps' `arm`: nothing to turn on or off.
fn never(_: bool) {}

/// Every sequence of three steps over the twelve, against a fresh store.
///
/// Exhaustive rather than sampled: 12³ = 1728 orderings, 5184 steps, and a
/// recorder is read after each of the 3888 that have one. TWO is the length at
/// which each recorder's precondition first becomes reachable — measured, every
/// mutant that this sweep kills is already RED at LEN = 2, with
/// `[MetaAdd(0)] then Delete(0)` and `[MetaAdd(1)] then MetaAdd(0)`. Three is
/// chosen so one sequence can reach a precondition, exercise it and close over
/// it; it costs 12× the orderings and buys no new witness.
#[test]
fn every_three_step_sequence_keeps_the_persistent_clauses() {
    const LEN: u32 = 3;
    let mut live = [0usize; 5];
    for code in 0..(ALPHABET.len() as u32).pow(LEN) {
        let mut fs = Fs::new(RamStorage::new());
        walk(&mut fs, code, LEN, &mut never, &mut live);
    }
    assert_recorders_were_live(live, &[0, 1, 2, 3]);
}

/// The same walk over a store the caller never scanned, which is the state a
/// reboot leaves: EF_META is UNKNOWN rather than confirmed, and `meta_add`'s
/// `known_absent` short-circuit does not fire. That is the door the 0x077C
/// databug came through, and a fresh `Fs::new` per sequence would never open it.
#[test]
fn every_three_step_sequence_survives_an_unscanned_reboot_between_them() {
    const LEN: u32 = 3;
    let mut live = [0usize; 5];
    for code in 0..(ALPHABET.len() as u32).pow(LEN) {
        let mut fs = Fs::new(RamStorage::new());
        let mut trail = walk(&mut fs, code, LEN, &mut never, &mut live);
        // Same medium, caches gone — `Fs::new` without `scan`.
        let mut rebooted = Fs::new(fs.into_storage());
        trail.push(Step::Reboot);
        for step in ALPHABET {
            // The trail GROWS. It used to be the PRE-reboot prefix handed to all
            // twelve, so a counterexample named a sequence that never ran and
            // could not be replayed from its own message.
            drive(&mut rebooted, step, &trail, &mut never, &mut live);
            trail.push(step);
        }
    }
    assert_recorders_were_live(live, &[0, 1, 2, 3]);
}

/// A medium whose reads fail while the budget is armed, so the walk meets
/// EF_META's FAULT path — the one `RamStorage` cannot produce and the one the
/// three fault-path recorders are about. A fault is not an absence, and the whole
/// of `NoFalseMetaAbsent` is that the cache must not confuse them.
///
/// The budget is shared with the driver rather than counted down blindly,
/// because the OBSERVATIONS must not be what fails: see `drive`.
struct FaultAfter {
    inner: RamStorage,
    armed: std::rc::Rc<std::cell::Cell<bool>>,
    err: bool,
}

impl FaultAfter {
    fn faulting(&mut self) -> bool {
        if self.armed.get() {
            self.err = true;
            return true;
        }
        self.err = false;
        false
    }
}

impl Storage for FaultAfter {
    fn read(&mut self, fid: u16, buf: &mut [u8]) -> Option<usize> {
        if self.faulting() {
            return None;
        }
        self.inner.read(fid, buf)
    }
    // READS ONLY, which is what the docstring above always said. The first
    // version faulted the writes too and that made the whole of
    // `NoRecordLostToMetaWrite` unreachable: its loss needs the EF_META read to
    // fail AND the rewrite to LAND, so with the write failing as well
    // `meta_add_reserve`'s `?` propagated and the blob was never touched — the
    // sweep stayed GREEN under `BugMetaAddDropsOnFault`, its own co-mutant. A
    // read that fails while an append succeeds is also the realistic shape for a
    // log-structured backend: a CRC failure on one item, a fresh page for the next.
    fn write(&mut self, fid: u16, data: &[u8]) -> Result<()> {
        self.err = false;
        self.inner.write(fid, data)
    }
    fn remove(&mut self, fid: u16) -> Result<()> {
        self.err = false;
        self.inner.remove(fid)
    }
    fn size(&mut self, fid: u16) -> Option<usize> {
        if self.faulting() {
            return None;
        }
        self.inner.size(fid)
    }
    fn last_error(&self) -> bool {
        self.err
    }
    fn for_each_key(&mut self, f: &mut dyn FnMut(u16)) -> bool {
        self.inner.for_each_key(f)
    }
}

/// The same walk with the medium failing for the duration of every step, so the
/// three fault-path recorders meet the state they are about: a `meta_add` that
/// cannot read the blob it is rewriting, a `meta_delete` that cannot read the blob
/// it is dropping from, and a `delete` whose drop the medium refuses.
///
/// Two steps, not three: a bystander's record is planted before the walk starts,
/// so two is already the shape both clauses need — one operation over the fault
/// that must not lose it, and one more to try to lose it afterwards.
#[test]
fn every_two_step_sequence_over_a_failing_medium_keeps_them_too() {
    const LEN: u32 = 2;
    let mut live = [0usize; 5];
    let armed = std::rc::Rc::new(std::cell::Cell::new(false));
    for code in 0..(ALPHABET.len() as u32).pow(LEN) {
        let mut seed = Fs::new(RamStorage::new());
        // A record for a bystander, so there is something for a rewrite to lose.
        seed.meta_add(VIEW_FIDS[2], b"keep").unwrap();
        let medium = FaultAfter {
            inner: seed.into_storage(),
            armed: armed.clone(),
            err: false,
        };
        // No `scan`: EF_META is UNKNOWN, so the fault is met head-on.
        let mut fs = Fs::new(medium);
        let handle = armed.clone();
        walk(&mut fs, code, LEN, &mut move |on| handle.set(on), &mut live);
    }
    // The three the fault is armed for. `Delete` joined them when the model gave
    // it a faulted disjunct, and its counter is the one that says the walk ever
    // reached a record standing over a value it had removed.
    assert_recorders_were_live(live, &[1, 2, 4]);
}

/// The recorders have to be able to FIRE, or the two sweeps above are a loop
/// over nothing. Each is driven from the state the model's `viol'` names,
/// assembled by hand rather than reached by the walk.
#[test]
fn each_recorder_answers_true_on_the_state_its_invariant_forbids() {
    let held = |meta: [bool; 3], val: [bool; 3], absent: bool| StoreView {
        meta,
        val,
        meta_absent: absent,
    };
    // A record over a gone value, at the delete of that file.
    assert!(delete_orphaned_metadata(
        &held([true, false, false], [false; 3], false),
        0
    ));
    assert!(!delete_orphaned_metadata(
        &held([true, false, false], [true, false, false], false),
        0
    ));
    // A bystander's record lost to someone else's write.
    let before = held([false, true, false], [false; 3], false);
    let after = held([true, false, false], [false; 3], false);
    assert!(meta_add_lost_a_record(&before, &after, 0));
    // ...and the subject's own record appearing is not a loss.
    assert!(!meta_add_lost_a_record(
        &before,
        &held([true, true, false], [false; 3], false),
        0
    ));
    // The blob read absent while a record stands.
    assert!(meta_delete_false_absent(&held(
        [false, true, false],
        [false; 3],
        true
    )));
    assert!(!meta_delete_false_absent(&held(
        [false; 3], [false; 3], true
    )));
}
