// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Borrow the encoded issuer fields. Trust and chain verification belong to
//! the relying party, including while F9 and its certificate are out of sync.

pub(crate) struct Certificate<'a> {
    pub subject: &'a [u8],
    pub validity: &'a [u8],
    pub public: &'a [u8],
    pub ski: Option<&'a [u8]>,
}

// Yubico SDK, PIV attestation statements, "Replacing the attestation key and cert".
const MAX_DER: usize = 3051;
const MAX_NAME: usize = 1028;

/// Single-octet tags, shortest definite lengths. Unlike find_tag this also
/// distinguishes a malformed suffix from the end of the input.
pub(crate) fn take<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (&tag, rest) = input.split_first()?;
    let (len, rest) = match rest {
        [n @ 0..=127, rest @ ..] => (usize::from(*n), rest),
        [0x81, n @ 128..=255, rest @ ..] => (usize::from(*n), rest),
        [0x82, hi @ 1..=255, lo, rest @ ..] => (usize::from(u16::from_be_bytes([*hi, *lo])), rest),
        _ => return None,
    };
    let (value, rest) = rest.split_at_checked(len)?;
    *input = rest;
    Some((tag, value))
}

fn field<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (actual, value) = take(input)?;
    (tag == actual).then_some(value)
}

fn only(mut input: &[u8], tag: u8) -> Option<&[u8]> {
    let value = field(&mut input, tag)?;
    input.is_empty().then_some(value)
}

fn encoded<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let before = *input;
    field(input, tag)?;
    before.get(..before.len() - input.len())
}

// X.690 §8.19. A base-128 arc cannot start with a zero continuation group.
fn oid(bytes: &[u8]) -> Option<&[u8]> {
    let mut start = true;
    for &byte in bytes {
        if start && byte == 0x80 {
            return None;
        }
        start = byte < 0x80;
    }
    (start && !bytes.is_empty()).then_some(bytes)
}

fn algorithm<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let raw = encoded(input, 0x30)?;
    let mut fields = only(raw, 0x30)?;
    oid(field(&mut fields, 6)?)?;
    if !fields.is_empty() {
        let (tag, value) = take(&mut fields)?;
        if tag == 0 || (tag == 5 && !value.is_empty()) {
            return None;
        }
        if tag == 6 {
            oid(value)?;
        }
    }
    fields.is_empty().then_some(raw)
}

fn name<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let raw = encoded(input, 0x30)?;
    let mut rdns = only(raw, 0x30)?;
    if rdns.is_empty() {
        return None;
    }
    while !rdns.is_empty() {
        let mut set = field(&mut rdns, 0x31)?;
        if set.is_empty() {
            return None;
        }
        while !set.is_empty() {
            let mut attr = field(&mut set, 0x30)?;
            oid(field(&mut attr, 6)?)?;
            let (tag, value) = take(&mut attr)?;
            if tag == 0x0c {
                core::str::from_utf8(value).ok()?;
            }
            if !attr.is_empty() || tag == 0 {
                return None;
            }
        }
    }
    Some(raw)
}

fn pair(hi: u8, lo: u8) -> Option<u8> {
    if !hi.is_ascii_digit() || !lo.is_ascii_digit() {
        return None;
    }
    Some((hi - b'0') * 10 + (lo - b'0'))
}

// RFC 5280 §4.1.2.5 requires seconds and Z. Even two GeneralizedTimes
// occupy only 36 bytes including the SEQUENCE, inside the SDK's 65-byte cap.
fn time(input: &mut &[u8]) -> Option<[u8; 7]> {
    let (tag, value) = take(input)?;
    let (century, rest) = match (tag, value) {
        (0x17, [first, ..]) => (if *first < b'5' { 20 } else { 19 }, value),
        (0x18, [a, b, rest @ ..]) => (pair(*a, *b)?, rest),
        _ => return None,
    };
    let &[a, b, c, d, e, f, g, h, i, j, k, l, b'Z'] = rest else {
        return None;
    };
    let year = pair(a, b)?;
    let month = pair(c, d)?;
    let day = pair(e, f)?;
    let hour = pair(g, h)?;
    let min = pair(i, j)?;
    let sec = pair(k, l)?;
    let days = match month {
        2 if year.is_multiple_of(4) && (year != 0 || century.is_multiple_of(4)) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    ((1..=days).contains(&day) && hour < 24 && min < 60 && sec < 60)
        .then_some([century, year, month, day, hour, min, sec])
}

fn extensions<'a>(input: &'a [u8], ski: &mut Option<&'a [u8]>) -> Option<()> {
    let mut list = only(input, 0x30)?;
    if list.is_empty() {
        return None;
    }
    while !list.is_empty() {
        let mut ext = field(&mut list, 0x30)?;
        let id = oid(field(&mut ext, 6)?)?;
        if ext.first() == Some(&1) && field(&mut ext, 1)? != [0xff] {
            return None;
        }
        let value = only(ext, 4)?;
        if id == [0x55, 0x1d, 0x0e] {
            let id = only(value, 4)?;
            if id.is_empty() || ski.replace(id).is_some() {
                return None;
            }
        }
    }
    Some(())
}

fn bits<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let bytes = field(input, 3)?.strip_prefix(&[0])?;
    (!bytes.is_empty()).then_some(bytes)
}

pub(crate) fn issuer(mut object: &[u8]) -> Option<Certificate<'_>> {
    let der = field(&mut object, 0x70)?;
    if der.len() > MAX_DER {
        return None;
    }
    if object.first() == Some(&0x71) && field(&mut object, 0x71)? != [0] {
        return None;
    }
    if !matches!(object, [] | [0xfe, 0]) {
        return None;
    }
    let mut cert = only(der, 0x30)?;
    let mut tbs = field(&mut cert, 0x30)?;
    let &[version @ (1 | 2)] = only(field(&mut tbs, 0xa0)?, 2)? else {
        return None;
    };
    // A positive INTEGER has at most one sign pad and only when needed.
    if matches!(
        field(&mut tbs, 2)?,
        [] | [0x80..=0xff, ..] | [0, 0..=127, ..]
    ) {
        return None;
    }
    if algorithm(&mut tbs)? != algorithm(&mut cert)? {
        return None;
    }
    bits(&mut cert)?;
    if !cert.is_empty() {
        return None;
    }
    name(&mut tbs)?;
    let validity = encoded(&mut tbs, 0x30)?;
    let mut times = only(validity, 0x30)?;
    if time(&mut times)? > time(&mut times)? || !times.is_empty() {
        return None;
    }
    let subject = name(&mut tbs)?;
    if subject.len() > MAX_NAME {
        return None;
    }
    let mut spki = field(&mut tbs, 0x30)?;
    algorithm(&mut spki)?;
    let public = bits(&mut spki)?;
    if !spki.is_empty() {
        return None;
    }
    for tag in [0x81, 0x82] {
        if tbs.first() == Some(&tag) {
            let (&unused, bytes) = field(&mut tbs, tag)?.split_first()?;
            if unused >= 8 || (unused != 0 && bytes.last()? & ((1u8 << unused) - 1) != 0) {
                return None;
            }
        }
    }
    let mut ski = None;
    if version == 2 && !tbs.is_empty() {
        extensions(field(&mut tbs, 0xa3)?, &mut ski)?;
    }
    tbs.is_empty().then_some(Certificate {
        subject,
        validity,
        public,
        ski,
    })
}
