// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use core::cell::Cell;

use super::*;

/// Records that it was wiped, so a test can see `Drop` reach `zeroize`.
struct Probe<'a>(&'a Cell<bool>);

impl Zeroize for Probe<'_> {
    fn zeroize(&mut self) {
        self.0.set(true);
    }
}

fn wipes_on_drop<T: ZeroizeOnDrop>(_: &T) {}

/// Fails, the way a flash write or a parse does on the path a wipe used to miss.
fn refuse() -> Result<(), ()> {
    Err(())
}

#[test]
fn a_secret_is_wiped_when_it_drops() {
    let wiped = Cell::new(false);
    let s = Secret::new(Probe(&wiped));
    wipes_on_drop(&s);
    assert!(!wiped.get());
    drop(s);
    assert!(wiped.get());
}

fn early_exit(wiped: &Cell<bool>) -> Result<(), ()> {
    let _held = Secret::new(Probe(wiped));
    refuse()?;
    Ok(())
}

#[test]
fn a_secret_is_wiped_on_an_early_return() {
    let wiped = Cell::new(false);
    assert!(early_exit(&wiped).is_err());
    assert!(wiped.get());
}

#[test]
fn a_guard_wipes_the_whole_buffer_on_an_early_return() {
    fn fill_then_fail(buf: &mut [u8]) -> Result<(), ()> {
        let mut g = WipeGuard::new(buf);
        g[..2].copy_from_slice(&[0xAA, 0xBB]);
        refuse()?;
        Ok(())
    }
    let mut buf = [0x55u8; 8];
    assert!(fill_then_fail(&mut buf).is_err());
    assert_eq!(buf, [0; 8]);
}

#[test]
fn a_guard_wipes_only_its_borrowed_slice_at_block_boundaries() {
    for length in [0, 1, 2, 15, 16, 17, 63, 64, 65, 3072] {
        let mut buf = vec![0xA5; length + 2];
        {
            let _held = WipeGuard::new(&mut buf[1..1 + length]);
        }
        assert_eq!(buf[0], 0xA5);
        assert!(buf[1..1 + length].iter().all(|&byte| byte == 0));
        assert_eq!(buf[length + 1], 0xA5);
    }
}

#[test]
fn zeroed_is_zero_and_writes_land() {
    let mut s = Secret::<[u8; 4]>::zeroed();
    assert_eq!(s.expose(), &[0; 4]);
    s.expose_mut()[3] = 7;
    assert_eq!(s.expose(), &[0, 0, 0, 7]);
}

#[test]
fn a_static_can_hold_one() {
    static HELD: Secret<[u32; 2]> = Secret::new([1, 2]);
    assert_eq!(HELD.expose(), &[1, 2]);
}

#[test]
fn wipe_zeroes_in_place_and_the_secret_stays_usable() {
    let mut s = Secret::new([7u8; 4]);
    s.wipe();
    assert_eq!(s.expose(), &[0; 4]);
    s.expose_mut()[1] = 9;
    assert_eq!(s.expose(), &[0, 9, 0, 0]);
}
