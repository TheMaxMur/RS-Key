// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

fn entry(key: u8, compressed: &[u8], array: &[u8], nonce: u8) -> Vec<u8> {
    let mut key_bytes = Secret::<[u8; 32]>::zeroed();
    key_bytes.expose_mut().fill(key);
    let mut found = [Assertion::default()];
    update(
        array,
        &[Some(key_bytes)],
        &mut found,
        &Large::Write {
            compressed: compressed.to_vec(),
            size: 55,
            nonce: [nonce; 12],
        },
    )
    .unwrap()
    .unwrap()
}

#[test]
fn replacing_a_blob_preserves_other_owners_and_rejects_bad_integrity() {
    let a = entry(1, b"first", &[], 1);
    let b = entry(2, b"second", &a, 2);
    let mut c = entry(1, b"third", &b, 3);
    let keys = [1, 2, 3].map(|n| {
        let mut k = Secret::<[u8; 32]>::zeroed();
        k.expose_mut().fill(n);
        Some(k)
    });
    let mut found = [
        Assertion::default(),
        Assertion::default(),
        Assertion::default(),
    ];
    assert_eq!(Decoder::new(&c).array().unwrap(), Some(2));
    assert!(
        update(&c, &keys, &mut found, &Large::Read)
            .unwrap()
            .is_none()
    );
    assert_eq!(found[0].blob, Blob::Data(b"third".to_vec(), 55));
    assert_eq!(found[1].blob, Blob::Data(b"second".to_vec(), 55));
    assert_eq!(found[2].blob, Blob::Absent);
    c[1] ^= 1;
    assert_eq!(
        update(&c, &keys, &mut found, &Large::Read),
        Err(malformed("large blob integrity check failed"))
    );
}

#[test]
fn direct_blob_response_preserves_size_and_compressed_bytes() {
    let mut e = Encoder::new(Vec::new());
    e.map(1)
        .unwrap()
        .str("largeBlob")
        .unwrap()
        .map(2)
        .unwrap()
        .str("blob")
        .unwrap()
        .bytes(b"data")
        .unwrap()
        .str("originalSize")
        .unwrap()
        .u32(123)
        .unwrap();
    let blob = direct(&mut Decoder::new(&e.into_writer())).unwrap().blob;
    assert_eq!(blob, Blob::Data(b"data".to_vec(), 123))
}
