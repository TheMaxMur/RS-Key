// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use cfbk_fs::Storage;
use cfbk_fs::storage::StorageState;

#[test]
fn torn_program_preserves_the_rest_of_the_mounted_image() {
    use std::io::{Seek, SeekFrom, Write};
    #[repr(align(4))]
    struct Word([u8; WORD]);
    let path = std::env::temp_dir().join(format!("cfbk-program-{}.store", std::process::id()));
    let mut file = fs::File::create_new(&path).unwrap();
    file.write_all(MAGIC).unwrap();
    file.write_all(&vec![0xff; PAGES * WORD * PAGE_WORDS])
        .unwrap();
    let mut flash = FlashFile::open(Some(path.clone()), Some(2)).unwrap();
    // A canary outside the programmed range detects a whole-image rewrite.
    file.seek(SeekFrom::End(-1)).unwrap();
    file.write_all(&[0x5a]).unwrap();
    let word = Word([0; WORD]);
    assert!(matches!(
        block_on(flash.write(SECTOR, &word.0)),
        Err(MockFlashError::EarlyShutoff(..))
    ));
    let saved = fs::read(&path).unwrap();
    fs::remove_file(path).unwrap();
    let at = MAGIC.len() + SECTOR as usize;
    assert_eq!(&saved[at..at + WORD], &[0, 0, 0xff, 0xff]);
    assert_eq!(saved.last(), Some(&0x5a));
}

#[test]
fn existing_legacy_image_migrates_on_open_and_keeps_its_geometry_and_values() {
    let path = std::env::temp_dir().join(format!("cfbk-auto-legacy-{}.store", std::process::id()));
    assert!(!path.exists());
    let flash = FlashFile::open(Some(path.clone()), None).unwrap();
    let mut legacy = cfbk_store::SeqStorage::new(
        flash,
        MAIN_RANGE,
        COUNTER_RANGE,
        Cache::new_uncached(),
        Cache::new_uncached(),
    );
    legacy.write(0xB000, b"existing owner").unwrap();
    let counter = cfbk_fs::counter::COUNTER_FIDS[0].get();
    legacy.write(counter, &1234_u32.to_le_bytes()).unwrap();
    drop(legacy);
    let mut store = open(Some(path.clone()), None, b"\x52\x53\x4bEMU01").unwrap();
    assert_eq!(store.state(), StorageState::Ready);
    let mut out = [0; 16];
    assert_eq!(store.read(0xB000, &mut out), Some(14));
    assert_eq!(&out[..14], b"existing owner");
    assert_eq!(store.read(counter, &mut out), Some(4));
    assert_eq!(&out[..4], &1234_u32.to_le_bytes());
    let medium = fs::read(&path).unwrap();
    assert_eq!(medium.len(), MAGIC.len() + PAGES * WORD * PAGE_WORDS);
    assert_eq!(&medium[..MAGIC.len()], MAGIC);
    drop(store);
    let mut reboot = open(Some(path.clone()), None, b"\x52\x53\x4bEMU01").unwrap();
    assert_eq!(reboot.read(0xB000, &mut out), Some(14));
    assert_eq!(fs::read(&path).unwrap(), medium);
    let refused = open(Some(path.clone()), None, b"DIFFERNT").unwrap();
    assert_eq!(refused.state(), StorageState::Recovery);
    assert_eq!(fs::read(&path).unwrap(), medium);
    fs::remove_file(path).unwrap();
}

#[test]
fn existing_wholly_erased_image_initializes_without_a_setup_command() {
    let path = std::env::temp_dir().join(format!("cfbk-auto-blank-{}.store", std::process::id()));
    assert!(!path.exists());
    let mut bytes = MAGIC.to_vec();
    bytes.resize(MAGIC.len() + PAGES * WORD * PAGE_WORDS, 0xFF);
    fs::write(&path, bytes).unwrap();
    let mut store = open(Some(path.clone()), None, b"\x52\x53\x4bEMU01").unwrap();
    assert_eq!(store.state(), StorageState::Ready);
    assert_eq!(store.read(0xB000, &mut []), None);
    assert!(!store.last_error());
    fs::remove_file(path).unwrap();
}
