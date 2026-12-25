// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use crate::FidoState;
use crate::consts::LARGEBLOB_INITIAL;
use minicbor::Encoder;
use minicbor::encode::write::Cursor;
use cfbk_crypto::Device;
use cfbk_crypto::pinproto;
use cfbk_crypto::pinproto::PinProto;
use cfbk_fs::Fs;
use cfbk_fs::storage::ram::RamStorage;

struct SeqRng(u64);
impl Rng for SeqRng {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (self.0 >> 33) as u8;
        }
    }
}

fn dev() -> Device<'static> {
    Device {
        serial_hash: &[0xAB; 32],
        serial_id: &[1, 2, 3, 4, 5, 6, 7, 8],
        otp_key: None,
        latched: false,
    }
}

const TOKEN: [u8; 32] = [0x99; 32];

#[test]
fn unknown_nested_largeblob_fields_preserve_an_explicit_zero_read() {
    let req = parse(&[0xa4, 1, 0, 3, 0, 7, 0x82, 0xa0, 0xf6, 8, 0xf6]).unwrap();
    assert!(req.get_present);
    assert_eq!((req.get, req.offset), (0, 0));
    assert!(matches!(
        parse(&[0xa1, 7, 0x82, 0xf6]),
        Err(CtapError::InvalidCbor)
    ));
}

fn armed(perms: u8) -> FidoState {
    let mut s = FidoState::new();
    s.paut.token = TOKEN;
    s.paut.permissions = perms;
    s.begin_using_token(false, 0);
    s
}

fn seeded_fs() -> Fs<RamStorage> {
    let mut fs = Fs::new(RamStorage::new());
    crate::tests::uv_optional(&mut fs);
    fs.put(EF_LARGEBLOB, &LARGEBLOB_INITIAL).unwrap();
    fs
}

/// `seeded_fs` plus a configured PIN — the state in which §6.10.2 requires a
/// verified pinUvAuthParam on every write.
fn seeded_fs_with_pin() -> Fs<RamStorage> {
    let mut fs = seeded_fs();
    let mut pin_file = [0u8; 35];
    pin_file[0] = 8; // retries
    pin_file[1] = 4; // length
    pin_file[2] = 1; // format
    fs.put(EF_PIN, &pin_file).unwrap();
    fs
}

fn run<S: cfbk_fs::Storage>(
    fs: &mut Fs<S>,
    state: &mut FidoState,
    req: &[u8],
    out: &mut [u8],
) -> CtapResult {
    let mut rng = SeqRng(1);
    let mut presence = crate::AlwaysConfirm;
    let mut ctx = Ctx {
        presence: &mut presence,
        dev: dev(),
        fs,
        rng: &mut rng,
        state,
        now_ms: 0,
    };
    large_blobs(&mut ctx, req, out)
}

// A valid serialized array: `body ‖ left16(SHA-256(body))`.
fn valid_blob(body: &[u8]) -> std::vec::Vec<u8> {
    let mut v = body.to_vec();
    v.extend_from_slice(&sha256(body)[..16]);
    v
}

fn get_request(get: u64, offset: u64) -> std::vec::Vec<u8> {
    let mut buf = [0u8; 32];
    let n = {
        let mut e = Encoder::new(Cursor::new(&mut buf[..]));
        e.map(2).unwrap();
        e.u8(0x01).unwrap().u64(get).unwrap();
        e.u8(0x03).unwrap().u64(offset).unwrap();
        e.writer().position()
    };
    buf[..n].to_vec()
}

// A SET request, MACing over 0xff×32 ‖ 0x0c ‖ 0x00 ‖ offset_le ‖ sha256(set).
fn set_request(
    offset: u64,
    length: Option<u64>,
    set: &[u8],
    token: &[u8; 32],
) -> std::vec::Vec<u8> {
    let mut vd = [0u8; 70];
    vd[..32].fill(0xff);
    vd[32] = CTAP_LARGE_BLOBS;
    vd[34..38].copy_from_slice(&(offset as u32).to_le_bytes());
    vd[38..70].copy_from_slice(&sha256(set));
    let mut mac = [0u8; 32];
    let mlen = pinproto::authenticate(PinProto::Two, token, &vd, &mut mac).unwrap();

    let mut buf = [0u8; 1100];
    let n = {
        let mut e = Encoder::new(Cursor::new(&mut buf[..]));
        e.map(4 + u64::from(length.is_some())).unwrap();
        e.u8(0x02).unwrap().bytes(set).unwrap();
        e.u8(0x03).unwrap().u64(offset).unwrap();
        if let Some(l) = length {
            e.u8(0x04).unwrap().u64(l).unwrap();
        }
        e.u8(0x05).unwrap().bytes(&mac[..mlen]).unwrap();
        e.u8(0x06).unwrap().u8(2).unwrap();
        e.writer().position()
    };
    buf[..n].to_vec()
}

fn get_bytes(out: &[u8], n: usize) -> std::vec::Vec<u8> {
    let mut d = Decoder::new(&out[..n]);
    assert_eq!(d.map().unwrap().unwrap(), 1);
    assert_eq!(d.u8().unwrap(), 0x01);
    d.bytes().unwrap().to_vec()
}

#[test]
fn get_default_blob() {
    let mut fs = seeded_fs();
    let mut state = FidoState::new();
    let mut out = [0u8; 128];
    // A fresh device returns the 17-byte CTAP2.1 default array.
    let n = run(&mut fs, &mut state, &get_request(1000, 0), &mut out).unwrap();
    assert_eq!(get_bytes(&out, n), LARGEBLOB_INITIAL.to_vec());
}

#[test]
fn get_zero_bytes_returns_empty_fragment() {
    // get=0 is a valid read of zero bytes (conformance LargeBlobs-1 P-2):
    // success with an empty fragment, not INVALID_PARAMETER.
    let mut fs = seeded_fs();
    let mut state = FidoState::new();
    let mut out = [0u8; 64];
    let n = run(&mut fs, &mut state, &get_request(0, 0), &mut out).unwrap();
    assert!(get_bytes(&out, n).is_empty());
}

#[test]
fn get_at_offset_truncates() {
    let mut fs = seeded_fs();
    let mut state = FidoState::new();
    let mut out = [0u8; 128];
    // Read 5 bytes from offset 2 → blob[2..7].
    let n = run(&mut fs, &mut state, &get_request(5, 2), &mut out).unwrap();
    assert_eq!(get_bytes(&out, n), LARGEBLOB_INITIAL[2..7].to_vec());
    // Read past the end clamps to size - offset.
    let n = run(&mut fs, &mut state, &get_request(1000, 15), &mut out).unwrap();
    assert_eq!(get_bytes(&out, n), LARGEBLOB_INITIAL[15..].to_vec());
}

#[test]
fn get_offset_beyond_size_rejected() {
    let mut fs = seeded_fs();
    let mut state = FidoState::new();
    let mut out = [0u8; 64];
    // The default blob is 17 bytes; offset 100 is past the end.
    assert_eq!(
        run(&mut fs, &mut state, &get_request(10, 100), &mut out),
        Err(CtapError::InvalidParameter)
    );
}

#[test]
fn a_read_at_the_stored_end_returns_an_empty_fragment() {
    let mut fs = seeded_fs();
    let mut state = FidoState::new();
    let mut out = [0; 64];
    let n = run(&mut fs, &mut state, &get_request(10, 17), &mut out).unwrap();
    assert_eq!(get_bytes(&out, n), Vec::<u8>::new());
}

#[test]
fn an_authenticated_array_at_the_storage_limit_commits_in_fragments() {
    let mut body = vec![0x81, 0x59, 0x0f, 0xda];
    body.extend_from_slice(&[0x5a; 4058]);
    let blob = valid_blob(&body);
    assert_eq!(blob.len(), 4078);
    let mut fs = seeded_fs_with_pin();
    let mut state = armed(PERM_LBW);
    let mut out = [0; 4096];
    for (index, fragment) in blob.chunks(1000).enumerate() {
        let offset = index * 1000;
        let req = set_request(
            offset as u64,
            (offset == 0).then_some(4078),
            fragment,
            &TOKEN,
        );
        assert_eq!(run(&mut fs, &mut state, &req, &mut out), Ok(0));
    }
    let n = run(&mut fs, &mut state, &get_request(4078, 0), &mut out).unwrap();
    assert_eq!(get_bytes(&out, n), blob);
}

#[test]
fn a_transport_sized_fragment_reaches_the_storage_bound_before_refusal() {
    for extra in [0, 1] {
        let mut fs = seeded_fs();
        let mut state = FidoState::new();
        let fragment = vec![0; MAX_FRAGMENT_LENGTH + extra];
        let mut request = vec![0; crate::consts::MAX_MSG_SIZE as usize + 1];
        let mut enc = Encoder::new(Cursor::new(request.as_mut_slice()));
        enc.map(3).unwrap();
        enc.u8(2).unwrap().bytes(&fragment).unwrap();
        enc.u8(3).unwrap().u8(0).unwrap();
        enc.u8(4).unwrap().u64(MAX_LARGE_BLOB_SIZE as u64).unwrap();
        let expected = if extra == 0 {
            CtapError::InvalidParameter
        } else {
            CtapError::InvalidLength
        };
        let len = enc.writer().position();
        assert_eq!(
            run(&mut fs, &mut state, &request[..len], &mut []),
            Err(expected)
        );
        let mut saved = [0; LARGEBLOB_INITIAL.len()];
        assert_eq!(fs.read(EF_LARGEBLOB, &mut saved), Some(saved.len()));
        assert_eq!(saved, LARGEBLOB_INITIAL);
    }
}

#[test]
fn set_single_fragment_roundtrips() {
    let mut fs = seeded_fs();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 64];
    let blob = valid_blob(b"a serialized large-blob array payload");
    let req = set_request(0, Some(blob.len() as u64), &blob, &TOKEN);
    assert_eq!(run(&mut fs, &mut state, &req, &mut out), Ok(0));
    // Persisted verbatim.
    let mut stored = [0u8; 256];
    let sn = fs.read(EF_LARGEBLOB, &mut stored).unwrap();
    assert_eq!(&stored[..sn], &blob[..]);
    // And read back through GET.
    let n = run(&mut fs, &mut state, &get_request(1000, 0), &mut out).unwrap();
    assert_eq!(get_bytes(&out, n), blob);
}

#[test]
fn set_multi_fragment_assembles() {
    let mut fs = seeded_fs();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 64];
    let blob = valid_blob(&[0xCD; 60]); // 76 bytes total
    let split = 50;
    let r1 = set_request(0, Some(blob.len() as u64), &blob[..split], &TOKEN);
    assert_eq!(run(&mut fs, &mut state, &r1, &mut out), Ok(0));
    // Not committed yet — flash still holds the previous (default) value.
    assert_eq!(fs.size(EF_LARGEBLOB), Some(LARGEBLOB_INITIAL.len()));
    let r2 = set_request(split as u64, None, &blob[split..], &TOKEN);
    assert_eq!(run(&mut fs, &mut state, &r2, &mut out), Ok(0));
    let mut stored = [0u8; 256];
    let sn = fs.read(EF_LARGEBLOB, &mut stored).unwrap();
    assert_eq!(&stored[..sn], &blob[..]);
}

#[test]
fn refused_continuations_preserve_the_authenticated_transfer() {
    let mut fs = seeded_fs_with_pin();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 64];
    let blob = valid_blob(&[0xCD; 60]);
    let split = 50;
    let first = set_request(0, Some(blob.len() as u64), &blob[..split], &TOKEN);
    assert_eq!(run(&mut fs, &mut state, &first, &mut out), Ok(0));

    let repeated_length = set_request(
        split as u64,
        Some(blob.len() as u64),
        &blob[split..],
        &TOKEN,
    );
    assert_eq!(
        run(&mut fs, &mut state, &repeated_length, &mut out),
        Err(CtapError::InvalidParameter)
    );
    let mut overrun = blob[split..].to_vec();
    overrun.push(0xEE);
    let too_long = set_request(split as u64, None, &overrun, &TOKEN);
    assert_eq!(
        run(&mut fs, &mut state, &too_long, &mut out),
        Err(CtapError::InvalidParameter)
    );
    let mut stored = [0u8; 128];
    let n = fs.read(EF_LARGEBLOB, &mut stored).unwrap();
    assert_eq!(&stored[..n], &LARGEBLOB_INITIAL);

    let final_fragment = set_request(split as u64, None, &blob[split..], &TOKEN);
    assert_eq!(run(&mut fs, &mut state, &final_fragment, &mut out), Ok(0));
    let n = fs.read(EF_LARGEBLOB, &mut stored).unwrap();
    assert_eq!(&stored[..n], &blob);
}

#[test]
fn set_wrong_sequence_rejected() {
    let mut fs = seeded_fs();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 64];
    let blob = valid_blob(&[0x01; 60]);
    let r1 = set_request(0, Some(blob.len() as u64), &blob[..50], &TOKEN);
    run(&mut fs, &mut state, &r1, &mut out).unwrap();
    // Resume at the wrong offset → INVALID_SEQ.
    let bad = set_request(99, None, &blob[50..], &TOKEN);
    assert_eq!(
        run(&mut fs, &mut state, &bad, &mut out),
        Err(CtapError::InvalidSeq)
    );
}

#[test]
fn set_integrity_failure_rejected() {
    let mut fs = seeded_fs();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 64];
    let mut blob = valid_blob(&[0x22; 40]);
    let last = blob.len() - 1;
    blob[last] ^= 0xFF; // corrupt the trailing SHA-256 tag
    let req = set_request(0, Some(blob.len() as u64), &blob, &TOKEN);
    assert_eq!(
        run(&mut fs, &mut state, &req, &mut out),
        Err(CtapError::IntegrityFailure)
    );
}

#[test]
fn set_bad_mac_rejected() {
    let mut fs = seeded_fs_with_pin();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 64];
    let blob = valid_blob(&[0x33; 30]);
    // MAC under the wrong token.
    let req = set_request(0, Some(blob.len() as u64), &blob, &[0x11; 32]);
    assert_eq!(
        run(&mut fs, &mut state, &req, &mut out),
        Err(CtapError::PinAuthInvalid)
    );
}

#[test]
fn set_without_lbw_permission_rejected() {
    let mut fs = seeded_fs_with_pin();
    // A correctly-MACed request but the token lacks largeBlobWrite.
    let mut state = armed(crate::state::PERM_MC);
    let mut out = [0u8; 64];
    let blob = valid_blob(&[0x44; 30]);
    let req = set_request(0, Some(blob.len() as u64), &blob, &TOKEN);
    assert_eq!(
        run(&mut fs, &mut state, &req, &mut out),
        Err(CtapError::PinAuthInvalid)
    );
}

#[test]
fn set_without_a_pin_needs_no_token() {
    // §6.10.2 gates the write on being "protected by some form of user verification
    // or the alwaysUv option ID is present and true"; the spec's note is explicit that
    // an array can be written without user verification while no PIN is configured.
    let mut fs = seeded_fs();
    let mut state = FidoState::new(); // no token in use at all
    let mut out = [0u8; 64];
    let blob = valid_blob(&[0x55; 40]);
    // MAC'd under a token nobody holds — irrelevant, the branch is skipped.
    let req = set_request(0, Some(blob.len() as u64), &blob, &[0x11; 32]);
    assert_eq!(run(&mut fs, &mut state, &req, &mut out), Ok(0));
    let mut stored = [0u8; 256];
    let sn = fs.read(EF_LARGEBLOB, &mut stored).unwrap();
    assert_eq!(&stored[..sn], &blob[..]);
}

#[test]
fn set_without_a_pin_still_needs_a_token_under_always_uv() {
    // The other half of the same condition: alwaysUv re-arms the requirement even
    // with no PIN configured.
    let mut fs = seeded_fs();
    fs.put(crate::consts::EF_ALWAYS_UV, &[1]).unwrap();
    let mut state = FidoState::new();
    let mut out = [0u8; 64];
    let blob = valid_blob(&[0x66; 40]);
    // A write carrying no pinUvAuthParam/protocol pair at all (keys 5 and 6 absent).
    let req = {
        let mut buf = [0u8; 1100];
        let n = {
            let mut e = Encoder::new(Cursor::new(&mut buf[..]));
            e.map(3).unwrap();
            e.u8(0x02).unwrap().bytes(&blob).unwrap();
            e.u8(0x03).unwrap().u64(0).unwrap();
            e.u8(0x04).unwrap().u64(blob.len() as u64).unwrap();
            e.writer().position()
        };
        buf[..n].to_vec()
    };
    assert_eq!(
        run(&mut fs, &mut state, &req, &mut out),
        Err(CtapError::PuatRequired)
    );
}

#[test]
fn get_rejects_write_only_parameters() {
    let mut fs = seeded_fs();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 128];
    // §6.10.2: on a `get`, `length` and the pinUvAuthParam pair are all
    // CTAP1_ERR_INVALID_PARAMETER — including a length of zero, which is present.
    let with_len = {
        let mut buf = [0u8; 32];
        let n = {
            let mut e = Encoder::new(Cursor::new(&mut buf[..]));
            e.map(3).unwrap();
            e.u8(0x01).unwrap().u64(10).unwrap();
            e.u8(0x03).unwrap().u64(0).unwrap();
            e.u8(0x04).unwrap().u64(0).unwrap();
            e.writer().position()
        };
        buf[..n].to_vec()
    };
    assert_eq!(
        run(&mut fs, &mut state, &with_len, &mut out),
        Err(CtapError::InvalidParameter)
    );
    let with_param = {
        let mut buf = [0u8; 64];
        let n = {
            let mut e = Encoder::new(Cursor::new(&mut buf[..]));
            e.map(4).unwrap();
            e.u8(0x01).unwrap().u64(10).unwrap();
            e.u8(0x03).unwrap().u64(0).unwrap();
            e.u8(0x05).unwrap().bytes(&[0u8; 32]).unwrap();
            e.u8(0x06).unwrap().u8(2).unwrap();
            e.writer().position()
        };
        buf[..n].to_vec()
    };
    assert_eq!(
        run(&mut fs, &mut state, &with_param, &mut out),
        Err(CtapError::InvalidParameter)
    );
    let with_proto = {
        let mut buf = [0u8; 32];
        let n = {
            let mut e = Encoder::new(Cursor::new(&mut buf[..]));
            e.map(3).unwrap();
            e.u8(0x01).unwrap().u64(10).unwrap();
            e.u8(0x03).unwrap().u64(0).unwrap();
            e.u8(0x06).unwrap().u8(2).unwrap();
            e.writer().position()
        };
        buf[..n].to_vec()
    };
    assert_eq!(
        run(&mut fs, &mut state, &with_proto, &mut out),
        Err(CtapError::InvalidParameter)
    );
}

#[test]
fn a_duplicate_offset_is_refused_without_changing_the_array() {
    let mut fs = seeded_fs();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 64];
    let req = {
        let mut buf = [0u8; 32];
        let n = {
            let mut e = Encoder::new(Cursor::new(&mut buf[..]));
            e.map(3).unwrap();
            e.u8(0x01).unwrap().u64(1).unwrap();
            e.u8(0x03).unwrap().u64(0).unwrap();
            e.u8(0x03).unwrap().u64(0).unwrap();
            e.writer().position()
        };
        buf[..n].to_vec()
    };
    assert_eq!(
        run(&mut fs, &mut state, &req, &mut out),
        Err(CtapError::InvalidCbor)
    );
    let n = fs.read(EF_LARGEBLOB, &mut out).unwrap();
    assert_eq!(&out[..n], &LARGEBLOB_INITIAL);
}

#[test]
fn an_oversized_set_fragment_is_refused_before_replacing_the_array() {
    let mut fs = seeded_fs();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 64];
    let blob = valid_blob(&std::vec![0x42; MAX_FRAGMENT_LENGTH]);
    let mut buf = std::vec![0u8; blob.len() + 32];
    let n = {
        let mut e = Encoder::new(Cursor::new(&mut buf[..]));
        e.map(3).unwrap();
        e.u8(0x02).unwrap().bytes(&blob).unwrap();
        e.u8(0x03).unwrap().u64(0).unwrap();
        e.u8(0x04).unwrap().u64(blob.len() as u64).unwrap();
        e.writer().position()
    };
    assert!(n <= crate::consts::MAX_MSG_SIZE as usize);
    assert_eq!(
        run(&mut fs, &mut state, &buf[..n], &mut out),
        Err(CtapError::InvalidLength)
    );
    let n = fs.read(EF_LARGEBLOB, &mut out).unwrap();
    assert_eq!(&out[..n], &LARGEBLOB_INITIAL);
}

#[test]
fn get_over_max_fragment_length_rejected() {
    let mut fs = seeded_fs();
    let mut state = FidoState::new();
    let mut out = [0u8; 128];
    // §6.10.2: "If the value of get is greater than maxFragmentLength, return
    // CTAP1_ERR_INVALID_LENGTH" — not a silent clamp.
    let req = get_request(MAX_FRAGMENT_LENGTH as u64 + 1, 0);
    assert_eq!(
        run(&mut fs, &mut state, &req, &mut out),
        Err(CtapError::InvalidLength)
    );
    // Exactly maxFragmentLength is fine.
    let req = get_request(MAX_FRAGMENT_LENGTH as u64, 0);
    assert!(run(&mut fs, &mut state, &req, &mut out).is_ok());
}

#[test]
fn set_minimum_length_array_is_hash_checked() {
    let mut fs = seeded_fs();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 64];
    // The 17-byte floor gets no exemption from the trailing-hash check.
    let mut bad = LARGEBLOB_INITIAL.to_vec();
    bad[16] ^= 0xff;
    let req = set_request(0, Some(bad.len() as u64), &bad, &TOKEN);
    assert_eq!(
        run(&mut fs, &mut state, &req, &mut out),
        Err(CtapError::IntegrityFailure)
    );
    // The genuine initial array still writes.
    let req = set_request(0, Some(17), &LARGEBLOB_INITIAL, &TOKEN);
    assert_eq!(run(&mut fs, &mut state, &req, &mut out), Ok(0));
}

#[test]
fn set_length_bounds_enforced() {
    let mut fs = seeded_fs();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 64];
    let req = set_request(0, Some(0), &[], &TOKEN);
    assert_eq!(
        run(&mut fs, &mut state, &req, &mut out),
        Err(CtapError::InvalidParameter)
    );
    // length < 17 → INVALID_PARAMETER.
    let req = set_request(0, Some(10), &[0u8; 10], &TOKEN);
    assert_eq!(
        run(&mut fs, &mut state, &req, &mut out),
        Err(CtapError::InvalidParameter)
    );
    // length > MAX_LARGE_BLOB_SIZE → LARGE_BLOB_STORAGE_FULL.
    let req = set_request(0, Some(MAX_LARGE_BLOB_SIZE as u64 + 1), &[0u8; 10], &TOKEN);
    assert_eq!(
        run(&mut fs, &mut state, &req, &mut out),
        Err(CtapError::LargeBlobStorageFull)
    );
}

#[test]
fn missing_offset_rejected() {
    let mut fs = seeded_fs();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 64];
    // {0x01: 100} — get without offset.
    let req = std::vec![0xA1, 0x01, 0x18, 100];
    assert_eq!(
        run(&mut fs, &mut state, &req, &mut out),
        Err(CtapError::InvalidParameter)
    );
}

#[test]
fn neither_get_nor_set_rejected() {
    let mut fs = seeded_fs();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 64];
    // {0x03: 0} — offset present, but no get and no set.
    let req = std::vec![0xA1, 0x03, 0x00];
    assert_eq!(
        run(&mut fs, &mut state, &req, &mut out),
        Err(CtapError::InvalidParameter)
    );
}

#[test]
fn both_get_and_set_rejected() {
    let mut fs = seeded_fs();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 64];
    // {0x01: 10, 0x02: h'00', 0x03: 0} — get and set together.
    let req = std::vec![0xA3, 0x01, 0x0A, 0x02, 0x41, 0x00, 0x03, 0x00];
    assert_eq!(
        run(&mut fs, &mut state, &req, &mut out),
        Err(CtapError::InvalidParameter)
    );
}

#[test]
fn max_u64_key_rejected_not_overflow() {
    // Regression for the fuzz crash `a1 1b ff..ff`: a map whose key is
    // `u64::MAX`. The ascending-key watermark `key + 1` used to overflow
    // (panic under debug-assertions, silent wrap on-device); it must now
    // reject the request instead of either.
    let mut fs = seeded_fs();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 64];
    // {u64::MAX: ...} — one entry, key 0xffff_ffff_ffff_ffff.
    let req = std::vec![
        0xA1, 0x1B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    ];
    assert_eq!(
        run(&mut fs, &mut state, &req, &mut out),
        Err(CtapError::InvalidCbor)
    );
}

#[test]
fn a_completed_transfer_disarms_the_accumulator() {
    // Audit run-28 F3: the commit branch used to leave `expected_length` and
    // `expected_next_offset` at the finished array's total, so a zero-length
    // fragment at that offset satisfied every check and re-ran the flash write —
    // seven bytes on the wire, and unauthenticated on a PIN-less key. A completed
    // transfer is terminal: the next write must start a fresh array at offset 0.
    let mut fs = seeded_fs();
    let mut state = FidoState::new();
    let mut out = [0u8; 64];
    let blob = valid_blob(&[0x77; 40]);
    let total = blob.len() as u64;
    let req = set_request(0, Some(total), &blob, &[0x11; 32]);
    assert_eq!(run(&mut fs, &mut state, &req, &mut out), Ok(0));

    // {2: h'', 3: total} — the re-commit. It must not reach the `put` again.
    let replay = set_request(total, None, &[], &[0x11; 32]);
    assert_eq!(
        run(&mut fs, &mut state, &replay, &mut out),
        Err(CtapError::InvalidSeq)
    );
    assert_eq!(state.lba.expected_length, 0);
    assert_eq!(state.lba.expected_next_offset, 0);

    // The stored array is untouched, and a fresh transfer still works.
    let mut stored = [0u8; 256];
    let sn = fs.read(EF_LARGEBLOB, &mut stored).unwrap();
    assert_eq!(&stored[..sn], &blob[..]);
    let next = valid_blob(&[0x99; 24]);
    let req = set_request(0, Some(next.len() as u64), &next, &[0x11; 32]);
    assert_eq!(run(&mut fs, &mut state, &req, &mut out), Ok(0));
    let sn = fs.read(EF_LARGEBLOB, &mut stored).unwrap();
    assert_eq!(&stored[..sn], &next[..]);
}

#[test]
fn a_multi_fragment_transfer_disarms_the_accumulator() {
    // Same invariant across the fragmented path, where the commit happens on the
    // last fragment rather than the first.
    let mut fs = seeded_fs_with_pin();
    let mut state = armed(PERM_LBW);
    let mut out = [0u8; 64];
    let blob = valid_blob(&[0x33; 60]);
    let total = blob.len() as u64;
    let req = set_request(0, Some(total), &blob[..40], &TOKEN);
    assert_eq!(run(&mut fs, &mut state, &req, &mut out), Ok(0));
    let req = set_request(40, None, &blob[40..], &TOKEN);
    assert_eq!(run(&mut fs, &mut state, &req, &mut out), Ok(0));
    assert_eq!(state.lba.expected_length, 0);

    let replay = set_request(total, None, &[], &TOKEN);
    assert_eq!(
        run(&mut fs, &mut state, &replay, &mut out),
        Err(CtapError::InvalidSeq)
    );
}

/// §6.10.2: an offset past the stored blob is `CTAP1_ERR_INVALID_PARAMETER`.
///
/// **This test cannot fail against the defect it documents**, and saying so is the
/// point: `usize` is 64-bit here and 32-bit on the device, so the old
/// `req.offset as usize` truncated `2^32 + 5` to 5 only on the target (audit
/// run-34 #38). What the fix buys is that the comparison now happens in the wire's
/// own width, so host and device agree — and this pins the bound either way.
#[test]
fn a_read_offset_beyond_usize_is_refused_not_wrapped() {
    let mut fs = seeded_fs();
    let mut state = FidoState::new();
    let mut out = [0u8; 512];
    for off in [1u64 << 32, (1u64 << 32) + 5, u64::MAX] {
        assert_eq!(
            run(&mut fs, &mut state, &get_request(1, off), &mut out),
            Err(CtapError::InvalidParameter),
            "offset {off} must be refused, not truncated"
        );
    }
}

/// Same protocol rule, same order, on the write path's own gate.
#[test]
fn an_unsupported_protocol_is_judged_before_the_missing_token() {
    let blob = valid_blob(&[0x66; 40]);
    for proto in [0u8, 3] {
        let mut fs = seeded_fs();
        fs.put(crate::consts::EF_ALWAYS_UV, &[1]).unwrap();
        let mut state = FidoState::new();
        let mut out = [0u8; 64];
        let mut buf = [0u8; 1100];
        let n = {
            let mut e = Encoder::new(Cursor::new(&mut buf[..]));
            e.map(4).unwrap();
            e.u8(0x02).unwrap().bytes(&blob).unwrap();
            e.u8(0x03).unwrap().u64(0).unwrap();
            e.u8(0x04).unwrap().u64(blob.len() as u64).unwrap();
            e.u8(0x06).unwrap().u64(proto as u64).unwrap();
            e.writer().position()
        };
        assert_eq!(
            run(&mut fs, &mut state, &buf[..n], &mut out),
            Err(CtapError::InvalidParameter),
            "protocol {proto}"
        );
    }
}

/// §6.10.2 gates the write on "the authenticator is protected by some form of user
/// verification", and this applet spells that `has_data(EF_PIN)` — the same
/// `false` for "no PIN configured" and for a probe the flash could not serve. An
/// unverified write cannot read the array (entries stay AEAD-sealed) but it can
/// destroy it, so the faulted probe is refused rather than let through.
#[test]
fn a_faulted_pin_probe_does_not_open_the_large_blob_write_gate() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    fs.put(EF_LARGEBLOB, &LARGEBLOB_INITIAL).unwrap();
    let mut pin_file = [0u8; 35];
    pin_file[0] = 8;
    pin_file[1] = 4;
    pin_file[2] = 1;
    fs.put(EF_PIN, &pin_file).unwrap();

    medium.stick(Some(EF_PIN));
    let mut state = FidoState::new();
    let mut out = [0u8; 128];
    let blob = valid_blob(&[0xA5; 8]);
    assert_eq!(
        run(
            &mut fs,
            &mut state,
            &set_request(0, Some(blob.len() as u64), &blob, &TOKEN),
            &mut out
        ),
        Err(CtapError::Other),
        "a faulted EF_PIN probe let an unverified host write the large-blob array"
    );
    assert_eq!(
        medium.value(EF_LARGEBLOB).as_deref(),
        Some(&LARGEBLOB_INITIAL[..]),
        "and the array it would have destroyed is still the one on flash"
    );
}

/// A two-fragment write, cut at every mutation it makes. The array on flash is the
/// old one or the new one and never a splice of the two: the fragments accumulate in
/// RAM and only the last one commits, so a cut can lose the transfer but cannot leave
/// a serialized array whose trailing SHA-256 no longer covers it — the check every
/// platform runs before trusting a blob (§6.10.3).
#[test]
fn a_torn_large_blob_write_leaves_a_whole_array() {
    let blob = valid_blob(&[0xCD; 60]);
    let split = 50;
    assert!(!cfbk_fs::cut::sweep_restarts(
        || {
            let (cut, medium) = cfbk_fs::storage::faults::Cut::new();
            let mut fs = Fs::new(cut);
            fs.put(EF_LARGEBLOB, &LARGEBLOB_INITIAL).unwrap();
            (fs, medium)
        },
        |fs| {
            let mut state = armed(PERM_LBW);
            let mut out = [0u8; 64];
            let first = set_request(0, Some(blob.len() as u64), &blob[..split], &TOKEN);
            let second = set_request(split as u64, None, &blob[split..], &TOKEN);
            run(fs, &mut state, &first, &mut out).is_ok()
                && run(fs, &mut state, &second, &mut out).is_ok()
        },
        |_| {},
        |fs, budget, _second, completed, medium| {
            let mut stored = [0u8; 256];
            let n = fs
                .read(EF_LARGEBLOB, &mut stored)
                .unwrap_or_else(|| panic!("budget {budget}: the array is gone altogether"));
            let array = &stored[..n];
            let (body, tail) = array.split_at(n - 16);
            assert_eq!(
                tail,
                &sha256(body)[..16],
                "budget {budget}: the array on flash no longer hashes to its own trailer — {:?}",
                medium.ops()
            );
            let whole = array == &blob[..] || array == LARGEBLOB_INITIAL;
            assert!(
                whole,
                "budget {budget}: neither the old array nor the new one — {:?}",
                medium.ops()
            );
            if completed {
                assert_eq!(
                    array,
                    &blob[..],
                    "budget {budget}: the write reported success and the old array survived"
                );
            }
        },
    ));
}

// The read-fault sweep lives in its own file; it needs this module's fixtures.
#[path = "largeblobs_reads_tests.rs"]
mod reads;
