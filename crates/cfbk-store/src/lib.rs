// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! [`cfbk_fs::Storage`] (FID → bytes) over two `sequential-storage` map partitions.
//!
//! The split is the point: the hot per-operation counters live in their own small
//! partition so their churn reclaims only their own pages, instead of advancing
//! the main ring into the credential pages and paying a multi-second cold
//! migration. [`is_counter_fid`] is the routing table.
//!
//! Generic over the flash and the two caches, so the same code runs on the
//! device's QSPI, on `sequential-storage`'s power-cuttable mock (the `power_cut`
//! fuzz target, which used to torture a hand-written mirror of this file) and on
//! a file behind `tools/emu`. A store that only the firmware could instantiate is
//! a store nothing could test.

// Host test builds link `std`: the RAM NOR flash the suite runs the store over
// wants a heap, and no test code reaches the firmware image.
#![cfg_attr(not(test), no_std)]

use core::ops::Range;

use embassy_futures::block_on;
use embedded_storage_async::nor_flash::{MultiwriteNorFlash, NorFlash};
use sequential_storage::cache::CacheImpl;
use sequential_storage::map::{MapConfig, MapStorage};

use cfbk_fs::Storage;
use cfbk_sdk::error::{Error, Result};

mod verified_flash;
use verified_flash::VerifiedFlash;

mod flash_buf;
pub use flash_buf::FlashBuf;

pub mod authenticated;
pub mod flash_quad;
pub mod flash_stream;
pub mod xip_pause;

/// Scratch for one map op; must fit the largest stored key+value.
const KV_BUF: usize = 4080;

// The 2-byte FID shares the scratch with the value, so the per-value ceiling the
// `Storage` trait publishes is exactly two under it.
const _: () = assert!(cfbk_fs::MAX_VALUE_BYTES == KV_BUF - 2);

/// Flash erase-sector size (RP2350 QSPI), = one `sequential-storage` page.
const SECTOR: usize = 4096;

// A `sequential-storage` item lives inside ONE page, so the ceiling is the sector
// minus the page and item headers — measured at 16 bytes, i.e. 4078 value bytes
// plus the 2-byte FID. Nothing type-checks this: a larger `MAX_VALUE_BYTES`
// compiles and then fails at runtime on the first write that big, which is how
// the 4094 first tried here was caught (`the_published_ceiling_is_the_one_the_
// scratch_can_hold`). Raise the sector, not this, if more is ever needed.
const _: () = assert!(KV_BUF <= SECTOR - 16);

/// Transient FID the [`Storage::compact`] lap churns to advance the main ring.
/// Routed to main (not a counter FID), it never reaches `Fs` and is removed at
/// the end of the lap — pick a slot no protocol uses (the FIDO 0xCExx fixed-file
/// block tops out at `EF_DEVICE_PIN` 0xCE20; creds start at 0xCF00, so 0xCEFE is free).
/// Shared with `cfbk_fs`, which must skip it in `Fs::scan`: `compact` writes it
/// straight through the backend, so counting it as a dynamic file cost a live key
/// its registration at the cap (audit run-36).
const SCRUB_FILLER_FID: u16 = cfbk_fs::EF_SCRUB_FILLER;
/// One throwaway record's payload during the scrub lap. Larger ⇒ fewer
/// `store_item` calls; must fit `KV_BUF` alongside the 2-byte key.
const SCRUB_FILLER: [u8; 1024] = [0xA5; 1024];

/// FID → bytes persistence over the two flash partitions (see [`is_counter_fid`]).
pub struct SeqStorage<
    F: NorFlash + MultiwriteNorFlash + Clone,
    CM: CacheImpl<u16>,
    CC: CacheImpl<u16>,
> {
    main: MapStorage<u16, VerifiedFlash<F>, CM>,
    counter: MapStorage<u16, VerifiedFlash<F>, CC>,
    buf: FlashBuf<KV_BUF>,
    /// Bytes one [`Storage::compact`] lap must push through the main ring to
    /// sweep it. Taken from the range, not a build constant: the `power_cut`
    /// fuzz target's ring is 8 pages against the board's 352, and a lap sized for
    /// the wrong one either misses pages it must scrub or writes 44× too much.
    main_len: usize,
    /// Whether the last `read`/`size` FAILED rather than finding the key absent —
    /// `Storage::last_error`. Both collapse into `None`, and `Fs` caches the second
    /// as a decided absence, so without this a transient fault opened every gate
    /// that reads `has_data` for the rest of the boot (audit run-36).
    last_err: bool,
}

/// Route the hot per-operation counters to the dedicated counter partition so their
/// churn never reclaims a credential/key page in the main partition. The set is
/// [`cfbk_fs::counter::COUNTER_FIDS`] plus the authenticated backend's private buckets.
pub fn is_counter_fid(fid: u16) -> bool {
    cfbk_fs::counter::COUNTER_FIDS.iter().any(|c| c.get() == fid)
        || authenticated::bound_counter::bucket_index(fid).is_some()
}

impl<F: NorFlash + MultiwriteNorFlash + Clone, CM: CacheImpl<u16>, CC: CacheImpl<u16>>
    SeqStorage<F, CM, CC>
{
    /// `main_range` / `counter_range` are erase-aligned, non-overlapping
    /// flash-offset windows (on the device, from `memory.x`); `flash` is a handle
    /// both partitions can hold, since `MapStorage` takes it by value.
    pub fn new(
        flash: F,
        main_range: Range<u32>,
        counter_range: Range<u32>,
        main_cache: CM,
        counter_cache: CC,
    ) -> Self {
        let main_len = (main_range.end - main_range.start) as usize;
        let flash = VerifiedFlash::new(flash);
        Self {
            main: MapStorage::new(flash.clone(), MapConfig::new(main_range), main_cache),
            counter: MapStorage::new(flash, MapConfig::new(counter_range), counter_cache),
            buf: FlashBuf::new(),
            main_len,
            last_err: false,
        }
    }
}

// sequential-storage is async-only; the blocking flash is wrapped in BlockingAsync,
// whose futures are ready on first poll, so block_on drives them synchronously.
impl<F: NorFlash + MultiwriteNorFlash + Clone, CM: CacheImpl<u16>, CC: CacheImpl<u16>> Storage
    for SeqStorage<F, CM, CC>
{
    const MAX_VALUE: usize = cfbk_fs::MAX_VALUE_BYTES;
    fn read(&mut self, fid: u16, buf: &mut [u8]) -> Option<usize> {
        let fetched = if is_counter_fid(fid) {
            block_on(self.counter.fetch_item::<&[u8]>(&mut self.buf, &fid))
        } else {
            block_on(self.main.fetch_item::<&[u8]>(&mut self.buf, &fid))
        };
        // Distinguish "absent" from "the read failed" for `Fs`, which memoises the
        // first as a decided fact — see `Storage::last_error`.
        self.last_err = fetched.is_err();
        let value = fetched.ok()??;
        let n = value.len().min(buf.len());
        buf[..n].copy_from_slice(&value[..n]);
        Some(value.len())
    }

    fn write(&mut self, fid: u16, data: &[u8]) -> Result<()> {
        if is_counter_fid(fid) {
            block_on(self.counter.store_item::<&[u8]>(&mut self.buf, &fid, &data))
        } else {
            block_on(self.main.store_item::<&[u8]>(&mut self.buf, &fid, &data))
        }
        .map_err(|_| Error::MemoryFatal)
    }

    /// Removes from BOTH partitions, not just the one [`is_counter_fid`] routes to.
    /// `for_each_key` walks both, so a copy in the other partition is invisible to
    /// `read` yet yielded on every pass — a record nothing can delete, and
    /// `authenticatorReset`'s sweep loops on it until its progress bound gives up.
    /// The routing has moved once already (`EF_CRED_CTR` 0xC001 joined the counter
    /// set at 0x0821, after 0x081D had been writing it to main), so this is a state
    /// the tree has produced, not a hypothetical. On a fid that was never misrouted
    /// the second call finds nothing and costs one ring walk.
    fn remove(&mut self, fid: u16) -> Result<()> {
        let main = block_on(self.main.remove_item(&mut self.buf, &fid));
        let counter = block_on(self.counter.remove_item(&mut self.buf, &fid));
        main.and(counter).map_err(|_| Error::MemoryFatal)
    }

    fn size(&mut self, fid: u16) -> Option<usize> {
        let fetched = if is_counter_fid(fid) {
            block_on(self.counter.fetch_item::<&[u8]>(&mut self.buf, &fid))
        } else {
            block_on(self.main.fetch_item::<&[u8]>(&mut self.buf, &fid))
        };
        self.last_err = fetched.is_err();
        let value = fetched.ok()??;
        Some(value.len())
    }

    fn last_error(&self) -> bool {
        self.last_err
    }

    fn for_each_key(&mut self, f: &mut dyn FnMut(u16)) -> bool {
        // Both partitions must complete before an un-yielded FID counts as absent:
        // `Fs::scan`'s `decided.fill` trusts only a globally complete enumeration.
        // Run both regardless of the first's result so `f` still sees every key it
        // can (the `&&` here is over the outcomes, not a short-circuit of the walk).
        let main_done = for_each_in(&mut self.main, &mut self.buf, f);
        let counter_done = for_each_in(&mut self.counter, &mut self.buf, f);
        main_done && counter_done
    }

    /// Physically scrub superseded records from the **main** partition (where
    /// every secret lives) by driving its `sequential-storage` ring a full lap.
    ///
    /// The library's `store_item` (overwrite) only appends, and `remove_item`
    /// only flips a header CRC — both leave the prior payload in flash, readable
    /// from a raw dump until the page is reclaimed. A page is reclaimed (its live
    /// items migrated forward, then the whole 4 KiB sector erased) only when the
    /// ring head needs it. So we write one partition's worth of throwaway records
    /// to force the head all the way around: every page that held data at entry
    /// is swept and erased, and the superseded copy of any migrated secret — in
    /// particular the chip-serial-sealed pre-OTP seed left by
    /// `migrate_keydev_boot` — is physically destroyed.
    ///
    /// One lap needs at most the main partition's length in fresh writes (less by however
    /// much live data is relocated en route), so `MAIN_LEN + SECTOR` guarantees a
    /// full sweep no matter how full the partition is. The counter partition holds
    /// only non-secret counters and churns on its own, so it is left untouched.
    /// This is a one-shot, multi-second provisioning cost (see the `EF_HARDENED`
    /// gate in `main`); it is crash-safe — an interrupted lap leaves the store in
    /// a valid state and re-runs on the next boot.
    fn compact(&mut self) -> Result<()> {
        let writes = (self.main_len + SECTOR).div_ceil(SCRUB_FILLER.len());
        let mut lap = Ok(());
        for i in 0..writes {
            let mut v = SCRUB_FILLER;
            v[0] = i as u8; // distinct payloads (defensive; store always appends)
            if block_on(self.main.store_item::<&[u8]>(
                &mut self.buf,
                &SCRUB_FILLER_FID,
                &v.as_slice(),
            ))
            .is_err()
            {
                lap = Err(Error::MemoryFatal);
                break;
            }
        }
        // Remove the filler on the FAILURE path too, not just the success one. An
        // early return left a live 1024-byte record behind, and `Fs::scan` counted
        // it against the dynamic-file budget until the next completed lap cleaned it
        // up (audit run-36); `is_fido_fid` does not cover it, so `authenticatorReset`
        // never would.
        block_on(self.main.remove_item(&mut self.buf, &SCRUB_FILLER_FID))
            .map_err(|_| Error::MemoryFatal)?;
        lap
    }
}

/// Iterate every live key in one partition (used by `for_each_key` over both).
/// Returns `true` iff the walk reached its natural `None` terminator, i.e. it
/// enumerated every live key. `MapItemIter::next` reaches `None` only after
/// cycling the full ring; the sole early exit is a read the backend could not
/// serve. A torn write is not one — but not because a cut yields plausible bytes:
/// at `WRITE_SIZE = 1` a cut leaves a half-programmed 8-byte item header whose
/// length CRC cannot match (`crc16` clamps `0xFFFF` away, so no length wears the
/// erased value) and `ItemHeader::read_new` answers `Error::Corrupted`. The walk
/// survives that because `ItemHeaderIter::traverse` skips `Corrupted` on purpose,
/// not because it never meets one. A `false` return therefore flags a truncated
/// enumeration the caller must not read as "those keys are absent".
fn for_each_in<F: NorFlash + MultiwriteNorFlash, C: CacheImpl<u16>>(
    map: &mut MapStorage<u16, F, C>,
    buf: &mut [u8],
    f: &mut dyn FnMut(u16),
) -> bool {
    let Ok(mut iter) = block_on(map.fetch_all_items(buf)) else {
        return false;
    };
    loop {
        match block_on(iter.next::<&[u8]>(buf)) {
            Ok(Some((key, _))) => f(key),
            Ok(None) => return true,
            Err(_) => return false,
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "page_probe_tests.rs"]
mod page_probe_tests;
