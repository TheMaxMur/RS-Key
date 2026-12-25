// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Only extract the attestation public key. The issuer and trust path belong to the RP.

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

// RFC 9881 id-ml-dsa-44, with absent parameters.
const ML_DSA_44: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
];

fn take<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (&first, rest) = input.split_first()?;
    if first != tag {
        return None;
    }
    let (len, rest) = match rest {
        [n @ 0..=127, rest @ ..] => (usize::from(*n), rest),
        [0x81, n @ 128..=255, rest @ ..] => (usize::from(*n), rest),
        [0x82, hi @ 1..=255, lo, rest @ ..] => (usize::from(u16::from_be_bytes([*hi, *lo])), rest),
        _ => return None,
    };
    let (value, tail) = rest.split_at_checked(len)?;
    *input = tail;
    Some(value)
}

pub(super) fn subject_key(mut input: &[u8]) -> Option<&[u8]> {
    let mut cert = take(&mut input, 0x30)?;
    let mut tbs = take(&mut cert, 0x30)?;
    let issuer_alg = take(&mut cert, 0x30)?;
    let sig = take(&mut cert, 3)?.strip_prefix(&[0])?;
    if !input.is_empty()
        || !cert.is_empty()
        || issuer_alg != ML_DSA_44
        || sig.len() != cfbk_crypto::MLDSA44_SIG_LEN
        || take(&mut tbs, 0xa0)? != [2, 1, 2]
        || take(&mut tbs, 2)?.is_empty()
        || take(&mut tbs, 0x30)? != issuer_alg
    {
        return None;
    }
    // issuer, validity and subject
    for _ in 0..3 {
        if take(&mut tbs, 0x30)?.is_empty() {
            return None;
        }
    }
    let mut spki = take(&mut tbs, 0x30)?;
    if take(&mut spki, 0x30)? != ML_DSA_44 {
        return None;
    }
    let key = take(&mut spki, 3)?.strip_prefix(&[0])?;
    take(&mut tbs, 0xa3)?;
    (spki.is_empty() && tbs.is_empty() && key.len() == cfbk_crypto::MLDSA44_PK_LEN).then_some(key)
}
