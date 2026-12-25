// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use crate::FidoState;
use crate::consts::ALG_ES256;
use crate::makecredential::make_credential;
use crate::seed::{clear_ppuat, ensure_ppuat, ensure_seed};
use minicbor::Encoder;
use minicbor::encode::write::Cursor;
use cfbk_crypto::{Device, pinproto, sha256};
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

const CDH: [u8; 32] = [0xCD; 32];
const TOKEN: [u8; 32] = [0x99; 32];

#[test]
fn unknown_nested_management_fields_and_transports_preserve_the_owner_ids() {
    let mut buffer = [0; 256];
    let mut e = Encoder::new(Cursor::new(&mut buffer[..]));
    e.map(4)
        .unwrap()
        .u8(1)
        .unwrap()
        .u8(1)
        .unwrap()
        .u8(2)
        .unwrap()
        .map(3)
        .unwrap();
    e.u8(2)
        .unwrap()
        .map(2)
        .unwrap()
        .str("transports")
        .unwrap()
        .array(2)
        .unwrap();
    e.str("usb")
        .unwrap()
        .str("nfc")
        .unwrap()
        .str("id")
        .unwrap()
        .bytes(b"credential")
        .unwrap();
    e.u8(3)
        .unwrap()
        .map(2)
        .unwrap()
        .str("future")
        .unwrap()
        .array(2)
        .unwrap()
        .map(0)
        .unwrap()
        .null()
        .unwrap();
    e.str("id").unwrap().bytes(b"user").unwrap();
    e.u8(99)
        .unwrap()
        .array(2)
        .unwrap()
        .map(0)
        .unwrap()
        .null()
        .unwrap();
    let end = e.writer().position();
    e.u8(5)
        .unwrap()
        .array(2)
        .unwrap()
        .map(0)
        .unwrap()
        .null()
        .unwrap()
        .u8(6)
        .unwrap()
        .null()
        .unwrap();
    let n = e.writer().position();
    let req = parse(&buffer[..n]).unwrap();
    assert_eq!(req.cred_id, Some(&b"credential"[..]));
    assert_eq!(req.user_id, Some(&b"user"[..]));
    assert_eq!(req.raw_subpara, &buffer[4..end]);
    for (case, truncated) in [
        &[0xa2, 1, 1, 5, 0x82, 0xf6][..],
        &[0xa2, 1, 1, 2, 0xa1, 0x18, 99, 0x82, 0xf6][..],
        &[0xa2, 1, 1, 2, 0xa1, 3, 0xa1, 0x61, b'x', 0x82, 0xf6][..],
        &[
            0xa2, 1, 1, 2, 0xa1, 2, 0xa1, 0x6a, b't', b'r', b'a', b'n', b's', b'p', b'o', b'r',
            b't', b's', 0x81, 0xf6,
        ][..],
    ]
    .into_iter()
    .enumerate()
    {
        let expected = if case == 3 {
            CtapError::CborUnexpectedType
        } else {
            CtapError::InvalidCbor
        };
        assert!(matches!(parse(truncated), Err(error) if error == expected));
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

fn armed(perms: u8) -> FidoState {
    let mut s = FidoState::new();
    s.paut.token = TOKEN;
    s.paut.permissions = perms;
    s.begin_using_token(false, 0);
    s
}

// A resident makeCredential request for (rp_id, user_id, name).
fn mc_request(rp_id: &str, uid: &[u8], name: &str) -> std::vec::Vec<u8> {
    mc_request_alg(rp_id, uid, name, ALG_ES256)
}

fn mc_request_alg(rp_id: &str, uid: &[u8], name: &str, alg: i64) -> std::vec::Vec<u8> {
    let mut buf = [0u8; 512];
    let n = {
        let mut e = Encoder::new(Cursor::new(&mut buf[..]));
        e.map(5).unwrap();
        e.u8(1).unwrap().bytes(&CDH).unwrap();
        e.u8(2)
            .unwrap()
            .map(1)
            .unwrap()
            .str("id")
            .unwrap()
            .str(rp_id)
            .unwrap();
        e.u8(3).unwrap().map(2).unwrap();
        e.str("id").unwrap().bytes(uid).unwrap();
        e.str("name").unwrap().str(name).unwrap();
        e.u8(4).unwrap().array(1).unwrap().map(2).unwrap();
        e.str("alg").unwrap().i64(alg).unwrap();
        e.str("type").unwrap().str("public-key").unwrap();
        e.u8(7)
            .unwrap()
            .map(1)
            .unwrap()
            .str("rk")
            .unwrap()
            .bool(true)
            .unwrap();
        e.writer().position()
    };
    buf[..n].to_vec()
}

// Register a resident credential, returning its (resident_id, pubkey x, y).
fn register<S: cfbk_fs::Storage>(
    fs: &mut Fs<S>,
    rng: &mut SeqRng,
    rp_id: &str,
    uid: &[u8],
    name: &str,
) -> (std::vec::Vec<u8>, [u8; 32], [u8; 32]) {
    crate::tests::uv_optional(fs);
    let mut out = [0u8; 1024];
    let mut state = FidoState::new();
    let n = {
        let mut presence = crate::AlwaysConfirm;
        let mut ctx = Ctx {
            presence: &mut presence,
            dev: dev(),
            fs,
            rng,
            state: &mut state,
            now_ms: 10,
        };
        make_credential(&mut ctx, &mc_request(rp_id, uid, name), &mut out).unwrap()
    };
    parse_mc(&out[..n])
}

// Pull (resident credId, pubkey x, y) out of a makeCredential response.
fn parse_mc(resp: &[u8]) -> (std::vec::Vec<u8>, [u8; 32], [u8; 32]) {
    let mut d = Decoder::new(resp);
    d.map().unwrap();
    d.u8().unwrap();
    d.str().unwrap(); // 1: "packed"
    d.u8().unwrap(); // 2
    let ad = d.bytes().unwrap();
    let cred_len = u16::from_be_bytes([ad[53], ad[54]]) as usize;
    let cred_id = ad[55..55 + cred_len].to_vec();
    let mut cd = Decoder::new(&ad[55 + cred_len..]);
    cd.map().unwrap();
    cd.u8().unwrap();
    cd.u8().unwrap();
    cd.u8().unwrap();
    cd.i64().unwrap();
    cd.i8().unwrap();
    cd.u8().unwrap();
    cd.i8().unwrap();
    let mut x = [0u8; 32];
    x.copy_from_slice(cd.bytes().unwrap());
    cd.i8().unwrap();
    let mut y = [0u8; 32];
    y.copy_from_slice(cd.bytes().unwrap());
    (cred_id, x, y)
}

fn setup() -> (Fs<RamStorage>, SeqRng) {
    let mut fs = Fs::new(RamStorage::new());
    crate::tests::uv_optional(&mut fs);
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    (fs, rng)
}

/// Mint a `pcmr` grant the way a platform can actually reach one: both issuance
/// paths require a PIN (§6.5.5.7.2/.3), and the reads refuse a grant without one as
/// a torn-reset leftover — so a harness that skips `EF_PIN` proves the refusal
/// rather than the grant.
fn grant_pcmr(fs: &mut Fs<RamStorage>, rng: &mut SeqRng) -> [u8; 32] {
    // Full-length record, not a stand-in: the verifier answers `CTAP2_ERR_OTHER`
    // to a short one, so a later test that drove a clientPIN command through this
    // would get that instead of a PIN check.
    let mut pin_file = [0u8; crate::clientpin::PIN_FILE_LEN];
    pin_file[0] = 8; // retries
    pin_file[1] = 4; // the PIN's own length, in code points
    pin_file[2] = 1;
    fs.put(EF_PIN, &pin_file).unwrap();
    *ensure_ppuat(&dev(), fs, rng).unwrap().expose()
}

// Encode a subCommandParams map, returning its raw CBOR bytes.
fn subpara_rpidhash(rp_hash: &[u8; 32]) -> std::vec::Vec<u8> {
    let mut buf = [0u8; 64];
    let n = {
        let mut e = Encoder::new(Cursor::new(&mut buf[..]));
        e.map(1).unwrap().u8(1).unwrap().bytes(rp_hash).unwrap();
        e.writer().position()
    };
    buf[..n].to_vec()
}

fn subpara_cred(cred_id: &[u8]) -> std::vec::Vec<u8> {
    let mut buf = [0u8; 128];
    let n = {
        let mut e = Encoder::new(Cursor::new(&mut buf[..]));
        e.map(1).unwrap().u8(2).unwrap().map(2).unwrap();
        e.str("id").unwrap().bytes(cred_id).unwrap();
        e.str("type").unwrap().str("public-key").unwrap();
        e.writer().position()
    };
    buf[..n].to_vec()
}

fn subpara_update(cred_id: &[u8], uid: &[u8], name: &str, dname: &str) -> std::vec::Vec<u8> {
    let mut buf = [0u8; 256];
    let n = {
        let mut e = Encoder::new(Cursor::new(&mut buf[..]));
        e.map(2).unwrap();
        e.u8(2).unwrap().map(2).unwrap();
        e.str("id").unwrap().bytes(cred_id).unwrap();
        e.str("type").unwrap().str("public-key").unwrap();
        e.u8(3).unwrap().map(3).unwrap();
        e.str("id").unwrap().bytes(uid).unwrap();
        e.str("name").unwrap().str(name).unwrap();
        e.str("displayName").unwrap().str(dname).unwrap();
        e.writer().position()
    };
    buf[..n].to_vec()
}

// A CBOR unsigned int: past 23 the value no longer fits the type byte.
fn push_uint(out: &mut std::vec::Vec<u8>, v: u8) {
    if v > 0x17 {
        out.push(0x18);
    }
    out.push(v);
}

// Build a credMgmt request, MACing over `subcommand ‖ subpara` under `token`.
fn cm_request(subcmd: u8, subpara: Option<&[u8]>, token: &[u8; 32]) -> std::vec::Vec<u8> {
    let mut payload = std::vec![subcmd];
    if let Some(sp) = subpara {
        payload.extend_from_slice(sp);
    }
    let mut mac = [0u8; 32];
    let mlen = pinproto::authenticate(PinProto::Two, token, &payload, &mut mac).unwrap();

    let mut req = std::vec::Vec::new();
    let fields = if subpara.is_some() { 4u8 } else { 3 };
    req.push(0xA0 | fields);
    req.push(0x01); // 1: subCommand
    push_uint(&mut req, subcmd);
    if let Some(sp) = subpara {
        req.push(0x02); // 2: subCommandParams (raw)
        req.extend_from_slice(sp);
    }
    req.extend_from_slice(&[0x03, 0x02]); // 3: pinUvAuthProtocol = 2
    req.push(0x04); // 4: pinUvAuthParam
    req.push(0x58);
    req.push(mlen as u8);
    req.extend_from_slice(&mac[..mlen]);
    req
}

// A bare {1: subcommand} request for the Next walkers.
fn cm_next(subcmd: u8) -> std::vec::Vec<u8> {
    std::vec![0xA1, 0x01, subcmd]
}

fn run<S: cfbk_fs::Storage>(
    fs: &mut Fs<S>,
    state: &mut FidoState,
    req: &[u8],
    out: &mut [u8],
) -> CtapResult {
    let mut rng = command_rng(fs);
    let mut presence = crate::AlwaysConfirm;
    let mut ctx = Ctx {
        presence: &mut presence,
        dev: dev(),
        fs,
        rng: &mut rng,
        state,
        now_ms: 100,
    };
    cred_mgmt(&mut ctx, req, out)
}

#[test]
fn metadata_counts_residents() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "a");
    register(&mut fs, &mut rng, "other.com", &[2, 2], "b");
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 256];
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x01, None, &TOKEN),
        &mut out,
    )
    .unwrap();
    let mut d = Decoder::new(&out[..n]);
    assert_eq!(d.map().unwrap().unwrap(), 2);
    assert_eq!(d.u8().unwrap(), 1);
    assert_eq!(d.u16().unwrap(), 2); // existing
    assert_eq!(d.u8().unwrap(), 2);
    assert_eq!(d.u16().unwrap(), MAX_RESIDENT_CREDENTIALS - 2); // remaining
}

#[test]
fn enumerate_rps_walks_then_not_allowed() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "a");
    register(&mut fs, &mut rng, "other.com", &[2, 2], "b");
    let mut state = armed(PERM_CM);

    // Begin → first RP + total = 2.
    let mut out = [0u8; 256];
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x02, None, &TOKEN),
        &mut out,
    )
    .unwrap();
    let (id1, hash1, total) = parse_rp(&out[..n], true);
    assert_eq!(total, Some(2));

    // getNextRP → second RP (no total field).
    let n = run(&mut fs, &mut state, &cm_next(0x03), &mut out).unwrap();
    let (id2, hash2, total2) = parse_rp(&out[..n], false);
    assert_eq!(total2, None);
    assert_ne!(id1, id2);
    assert_eq!(hash1, sha256(id1.as_bytes()));
    assert_eq!(hash2, sha256(id2.as_bytes()));

    // Exhausted → NotAllowed.
    assert_eq!(
        run(&mut fs, &mut state, &cm_next(0x03), &mut out),
        Err(CtapError::NotAllowed)
    );
}

/// An enumerate walk belongs to the channel whose *Begin* opened it. §6.8 exempts
/// the *Next* subcommands from carrying a pinUvAuthParam of their own — they
/// inherit the Begin's authorization — so without a channel check a second process
/// can call `getNextRP` on its own channel and read the relying-party ids the
/// first channel's token authorized, having presented no token at all.
///
/// Ported from OpenSK, which keeps every multi-call sequence in one slot that any
/// other command clears (`StatefulCommand`); the sibling hole in the assertion
/// walk is `get_next_assertion_refuses_a_second_channel`.
#[test]
fn enumerate_rps_refuses_a_second_channel() {
    const CHANNEL_A: u32 = 0x0100_0000;
    const CHANNEL_B: u32 = 0x0200_0000;

    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "a");
    register(&mut fs, &mut rng, "other.com", &[2, 2], "b");
    let mut state = armed(PERM_CM);

    state.channel = CHANNEL_A;
    let mut out = [0u8; 256];
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x02, None, &TOKEN),
        &mut out,
    )
    .unwrap();
    assert_eq!(parse_rp(&out[..n], true).2, Some(2), "a walk is open");

    state.channel = CHANNEL_B;
    assert_eq!(
        run(&mut fs, &mut state, &cm_next(0x03), &mut out),
        Err(CtapError::NotAllowed),
        "another channel may not walk this one's enumeration"
    );
}

#[test]
fn dropping_the_token_strands_a_walk_in_progress() {
    // The Next walkers carry no pinUvAuthParam of their own (CTAP 2.1 §6.8) — they
    // inherit the Begin's authorization, so retiring that token must end the walk
    // rather than let it keep enumerating the store.
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "a");
    register(&mut fs, &mut rng, "other.com", &[2, 2], "b");
    let mut out = [0u8; 256];

    for drop_token in [0, 1] {
        let mut state = armed(PERM_CM);
        run(
            &mut fs,
            &mut state,
            &cm_request(0x02, None, &TOKEN),
            &mut out,
        )
        .unwrap();
        if drop_token == 0 {
            state.stop_using_token();
        } else {
            state.reset_pin_uv_auth_token(&mut SeqRng(9));
        }
        assert_eq!(
            run(&mut fs, &mut state, &cm_next(0x03), &mut out),
            Err(CtapError::NotAllowed)
        );
    }
}

fn parse_rp(resp: &[u8], begin: bool) -> (std::string::String, [u8; 32], Option<u8>) {
    let mut d = Decoder::new(resp);
    let fields = d.map().unwrap().unwrap();
    assert_eq!(fields, if begin { 3 } else { 2 });
    assert_eq!(d.u8().unwrap(), 3);
    assert_eq!(d.map().unwrap().unwrap(), 1);
    assert_eq!(d.str().unwrap(), "id");
    let id = d.str().unwrap().to_string();
    assert_eq!(d.u8().unwrap(), 4);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(d.bytes().unwrap());
    let total = if begin {
        assert_eq!(d.u8().unwrap(), 5);
        Some(d.u8().unwrap())
    } else {
        None
    };
    (id, hash, total)
}

#[test]
fn enumeration_after_switching_composite_builds() {
    let (mut fs, mut rng) = setup();
    let rp = "example.com";
    let request = cm_request(
        0x04,
        Some(&subpara_rpidhash(&sha256(rp.as_bytes()))),
        &TOKEN,
    );
    let mut state = armed(PERM_CM);
    let mut out = [0; crate::consts::MAX_MSG_SIZE as usize];
    let (alice, ..) = register(&mut fs, &mut rng, rp, b"alice", "Alice");
    let bob = crate::tests::store_draft_key(&mut fs, &mut rng, &dev());
    let (carol, ..) = register(&mut fs, &mut rng, rp, b"carol", "Carol");
    let generation = fs.write_gen();
    let n = run(&mut fs, &mut state, &request, &mut out).unwrap();
    let total = if cfg!(feature = "composite-pqc") {
        3
    } else {
        2
    };
    assert_eq!(parse_cred(&out[..n], true).3, Some(total));
    assert_eq!(enumerated_cred_id(&out[..n]), alice);
    let next = cm_next(0x05);
    if cfg!(feature = "composite-pqc") {
        let n = run(&mut fs, &mut state, &next, &mut out).unwrap();
        assert_eq!(enumerated_cred_id(&out[..n]), bob);
    }
    let n = run(&mut fs, &mut state, &next, &mut out).unwrap();
    assert_eq!(enumerated_cred_id(&out[..n]), carol);
    assert_eq!(
        run(&mut fs, &mut state, &next, &mut out),
        Err(CtapError::NotAllowed)
    );
    assert_eq!(fs.write_gen(), generation);
}

#[cfg(not(feature = "composite-pqc"))]
#[test]
fn enumeration_keeps_an_unsupported_record_until_the_next_build() {
    let (mut fs, mut rng) = setup();
    crate::tests::store_draft_key(&mut fs, &mut rng, &dev());
    let mut state = armed(PERM_CM);
    let request = cm_request(
        0x04,
        Some(&subpara_rpidhash(&sha256(b"example.com"))),
        &TOKEN,
    );
    let mut out = [0; 512];
    assert_eq!(
        run(&mut fs, &mut state, &request, &mut out),
        Err(CtapError::NoCredentials)
    );
    let (id, ..) = register(&mut fs, &mut rng, "example.com", b"alice", "Alice");
    let n = run(&mut fs, &mut state, &request, &mut out).unwrap();
    assert_eq!(enumerated_cred_id(&out[..n]), id);
    assert_eq!(parse_cred(&out[..n], true).3, Some(1));
    assert_eq!(cred_slots(&mut fs).len(), 2);
}

#[test]
fn enumerate_credentials_returns_matching_pubkey() {
    let (mut fs, mut rng) = setup();
    // Two creds for the same rp (distinct users), one for another rp.
    let (_id_a, xa, ya) = register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    let (_id_b, xb, yb) = register(&mut fs, &mut rng, "example.com", &[2, 2], "bob");
    register(&mut fs, &mut rng, "other.com", &[3, 3], "carol");
    let rp_hash = sha256(b"example.com");
    let mut state = armed(PERM_CM);

    // Begin → first of two, total = 2, COSE key matches one of the registered keys.
    let mut out = [0u8; 512];
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&rp_hash)), &TOKEN),
        &mut out,
    )
    .unwrap();
    let (uid1, x1, y1, total) = parse_cred(&out[..n], true);
    assert_eq!(total, Some(2));

    // getNextCredential → the other one.
    let n = run(&mut fs, &mut state, &cm_next(0x05), &mut out).unwrap();
    let (uid2, x2, y2, total2) = parse_cred(&out[..n], false);
    assert_eq!(total2, None);
    assert_ne!(uid1, uid2);

    // The two returned keys are exactly the two registered keys (in some order).
    let got = [(x1, y1), (x2, y2)];
    assert!(got.contains(&(xa, ya)));
    assert!(got.contains(&(xb, yb)));

    // Exhausted → NotAllowed.
    assert_eq!(
        run(&mut fs, &mut state, &cm_next(0x05), &mut out),
        Err(CtapError::NotAllowed)
    );
}

#[test]
fn starting_a_credential_walk_ends_the_rp_walk() {
    // Only one enumerate walk lives at a time: `enumerateCredentialsBegin` is a
    // credentialManagement command that continues no RP walk, so §6's
    // "exclusively preceded" retires it. Measured the same way on a YubiKey 5.7.4
    // — Begin RPs, enumerateCredentialsBegin, getNextRP answers 0x30 — and OpenSK
    // keeps every such sequence in one slot for the same reason.
    //
    // This replaces a test that interleaved the two walks and asserted both
    // survived. That was the guard for the per-walk slot cursors, which are still
    // separate fields; what it can still prove is the half that outlives the
    // rule — the credential walk that took over runs to completion on its own
    // cursor, so the RP walk's did not corrupt it on the way out.
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    register(&mut fs, &mut rng, "example.com", &[2, 2], "bob");
    register(&mut fs, &mut rng, "other.com", &[3, 3], "carol");
    let rp_hash = sha256(b"example.com");
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 512];

    // Begin both walks (2 RPs; 2 creds for example.com).
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x02, None, &TOKEN),
        &mut out,
    )
    .unwrap();
    let (rp1, _, rp_total) = parse_rp(&out[..n], true);
    assert_eq!(rp_total, Some(2));
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&rp_hash)), &TOKEN),
        &mut out,
    )
    .unwrap();
    let (cu1, _, _, cred_total) = parse_cred(&out[..n], true);
    assert_eq!(cred_total, Some(2));

    // The RP walk did not survive the credential Begin.
    assert_eq!(
        run(&mut fs, &mut state, &cm_next(0x03), &mut out),
        Err(CtapError::NotAllowed),
        "enumerateCredentialsBegin continues no RP walk, so it ends the one open"
    );

    // The credential walk that took over still runs to its end on its own cursor.
    let n = run(&mut fs, &mut state, &cm_next(0x05), &mut out).unwrap();
    let (cu2, _, _, _) = parse_cred(&out[..n], false);
    assert_ne!(cu1, cu2, "no credential skipped or repeated");
    assert_eq!(
        run(&mut fs, &mut state, &cm_next(0x05), &mut out),
        Err(CtapError::NotAllowed)
    );
    let _ = rp1;
}

fn parse_cred(resp: &[u8], begin: bool) -> (std::vec::Vec<u8>, [u8; 32], [u8; 32], Option<u8>) {
    let mut d = Decoder::new(resp);
    let fields = d.map().unwrap().unwrap();
    // 6/7/8 [+9 on Begin] + 0x0A credProtect + 0x0C thirdPartyPayment (both
    // always emitted; 0x0A defaults to level 1 when the credential has none).
    assert_eq!(fields, if begin { 6 } else { 5 });
    // 0x06 user
    assert_eq!(d.u8().unwrap(), 6);
    let um = d.map().unwrap().unwrap();
    let mut uid = std::vec::Vec::new();
    for _ in 0..um {
        match d.str().unwrap() {
            "id" => uid = d.bytes().unwrap().to_vec(),
            _ => {
                d.skip().unwrap();
            }
        }
    }
    // 0x07 credentialId
    assert_eq!(d.u8().unwrap(), 7);
    d.skip().unwrap();
    // 0x08 publicKey (COSE EC2)
    assert_eq!(d.u8().unwrap(), 8);
    assert_eq!(d.map().unwrap().unwrap(), 5);
    d.u8().unwrap();
    d.u8().unwrap();
    d.u8().unwrap();
    d.i64().unwrap();
    d.i8().unwrap();
    d.u8().unwrap();
    d.i8().unwrap();
    let mut x = [0u8; 32];
    x.copy_from_slice(d.bytes().unwrap());
    d.i8().unwrap();
    let mut y = [0u8; 32];
    y.copy_from_slice(d.bytes().unwrap());
    let total = if begin {
        assert_eq!(d.u8().unwrap(), 9);
        Some(d.u8().unwrap())
    } else {
        None
    };
    (uid, x, y, total)
}

// The CTAP 2.1 large-blob design, which a `largeblob-ext` build withdraws
// wholesale (§12.4: "Authenticators MUST NOT support both extensions").
#[cfg(not(feature = "largeblob-ext"))]
#[test]
fn enumerate_emits_extension_fields() {
    let (mut fs, mut rng) = setup();
    let rp_hash = sha256(b"example.com");

    // Register a resident credential with credProtect=3 + largeBlobKey.
    let mut buf = [0u8; 512];
    let req = {
        let mut e = Encoder::new(Cursor::new(&mut buf[..]));
        e.map(6).unwrap();
        e.u8(1).unwrap().bytes(&CDH).unwrap();
        e.u8(2)
            .unwrap()
            .map(1)
            .unwrap()
            .str("id")
            .unwrap()
            .str("example.com")
            .unwrap();
        e.u8(3).unwrap().map(2).unwrap();
        e.str("id").unwrap().bytes(&[7, 7, 7, 7]).unwrap();
        e.str("name").unwrap().str("a").unwrap();
        e.u8(4).unwrap().array(1).unwrap().map(2).unwrap();
        e.str("alg").unwrap().i64(ALG_ES256).unwrap();
        e.str("type").unwrap().str("public-key").unwrap();
        e.u8(6).unwrap().map(2).unwrap();
        e.str("credProtect").unwrap().u64(3).unwrap();
        e.str("largeBlobKey").unwrap().bool(true).unwrap();
        e.u8(7)
            .unwrap()
            .map(1)
            .unwrap()
            .str("rk")
            .unwrap()
            .bool(true)
            .unwrap();
        e.writer().position()
    };
    let mut out = [0u8; 1024];
    {
        let mut state = FidoState::new();
        let mut presence = crate::AlwaysConfirm;
        let mut ctx = Ctx {
            presence: &mut presence,
            dev: dev(),
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            now_ms: 10,
        };
        make_credential(&mut ctx, &buf[..req], &mut out).unwrap();
    }

    // enumerateCredentialsBegin → response carries 0x0A/0x0B/0x0C.
    let mut state = armed(PERM_CM);
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&rp_hash)), &TOKEN),
        &mut out,
    )
    .unwrap();
    let mut d = Decoder::new(&out[..n]);
    let fields = d.map().unwrap().unwrap();
    let (mut cp, mut lbk, mut tpp) = (None, None, None);
    for _ in 0..fields {
        match d.u8().unwrap() {
            0x0A => cp = Some(d.u64().unwrap()),
            0x0B => lbk = Some(d.bytes().unwrap().to_vec()),
            0x0C => tpp = Some(d.bool().unwrap()),
            _ => {
                d.skip().unwrap();
            }
        }
    }
    assert_eq!(cp, Some(3), "credProtect");
    assert_eq!(tpp, Some(false), "thirdPartyPayment always emitted");
    // 0x0B is the derived largeBlobKey of the stored credential. A v2 resident
    // credential keys it off the stable resident id (rec[32..RECORD_PREFIX]), not
    // the box, so that prefix is the expected derivation input.
    let mut rec = [0u8; 1024];
    let _m = fs.read(EF_CRED, &mut rec).unwrap();
    let seed = crate::seed::load_keydev(&dev(), &mut fs).unwrap();
    let expected = derive_large_blob_key(seed.expose(), &rec[32..RECORD_PREFIX]);
    assert_eq!(lbk.as_deref(), Some(&expected[..]));
}

#[test]
fn enumerate_defaults_cred_protect_to_level_one() {
    // A credential created without a credProtect extension still reports
    // credProtect = 1 (userVerificationOptional) — the field is always
    // present (conformance CredMgmt-EnumerateCredentials P-1).
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[5, 5], "dave");
    let rp_hash = sha256(b"example.com");
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 512];
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&rp_hash)), &TOKEN),
        &mut out,
    )
    .unwrap();
    let mut d = Decoder::new(&out[..n]);
    let fields = d.map().unwrap().unwrap();
    let mut cp = None;
    for _ in 0..fields {
        match d.u8().unwrap() {
            0x0A => cp = Some(d.u64().unwrap()),
            _ => {
                d.skip().unwrap();
            }
        }
    }
    assert_eq!(cp, Some(1), "default credProtect is level 1");
}

#[test]
fn enumerate_credentials_requires_rpidhash() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "a");
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 256];
    // 0x04 with no subCommandParams → MissingParameter.
    assert_eq!(
        run(
            &mut fs,
            &mut state,
            &cm_request(0x04, None, &TOKEN),
            &mut out
        ),
        Err(CtapError::MissingParameter)
    );
}

/// §6.8.5/6.8.6: an rpId-scoped `cm` token may delete or rename credentials of *that*
/// rp — the token's permissions RP ID is matched against the credential's rp, not
/// required to be absent. Another rp's credential, and an id that matches nothing,
/// both come back PIN_AUTH_INVALID so the code never reveals who owns an id.
#[test]
fn rp_scoped_token_manages_only_its_own_credentials() {
    let (mut fs, mut rng) = setup();
    let (mine, ..) = register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    let (theirs, ..) = register(&mut fs, &mut rng, "other.com", &[3, 3], "carol");
    let mut state = armed(PERM_CM);
    state.paut.rp_id_hash = sha256(b"example.com");
    state.paut.has_rp_id = true;
    let mut out = [0u8; 256];

    // Another rp's credential: refused, and still there afterwards.
    assert_eq!(
        run(
            &mut fs,
            &mut state,
            &cm_request(0x06, Some(&subpara_cred(&theirs)), &TOKEN),
            &mut out,
        ),
        Err(CtapError::PinAuthInvalid)
    );
    // An id nobody owns: the same code, not NO_CREDENTIALS.
    assert_eq!(
        run(
            &mut fs,
            &mut state,
            &cm_request(
                0x06,
                Some(&subpara_cred(&[0xAB; CRED_RESIDENT_LEN])),
                &TOKEN
            ),
            &mut out,
        ),
        Err(CtapError::PinAuthInvalid)
    );
    // Its own: allowed.
    assert_eq!(
        run(
            &mut fs,
            &mut state,
            &cm_request(0x06, Some(&subpara_cred(&mine)), &TOKEN),
            &mut out,
        ),
        Ok(0)
    );
    assert!(rp_present(
        &mut fs,
        &mut armed(PERM_CM),
        &sha256(b"other.com")
    ));
}

#[test]
fn delete_credential_drops_count_and_rp() {
    let (mut fs, mut rng) = setup();
    let (id_a, ..) = register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    register(&mut fs, &mut rng, "example.com", &[2, 2], "bob");
    register(&mut fs, &mut rng, "other.com", &[3, 3], "carol");
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 256];

    // Delete alice → metadata count 3 → 2, example.com RP still present (bob remains).
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x06, Some(&subpara_cred(&id_a)), &TOKEN),
        &mut out,
    )
    .unwrap();
    assert_eq!(n, 0);
    assert_eq!(metadata_count(&mut fs, &mut state), 2);
    assert!(rp_present(&mut fs, &mut state, &sha256(b"example.com")));

    // Delete carol (sole cred for other.com) → its RP record disappears. Look
    // her up by enumerating other.com (we did not capture her id at register).
    let other = sha256(b"other.com");
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&other)), &TOKEN),
        &mut out,
    )
    .unwrap();
    let mut d = Decoder::new(&out[..n]);
    d.map().unwrap();
    d.u8().unwrap();
    d.skip().unwrap(); // user
    d.u8().unwrap(); // 7
    d.map().unwrap();
    assert_eq!(d.str().unwrap(), "id");
    let carol_id = d.bytes().unwrap().to_vec();
    run(
        &mut fs,
        &mut state,
        &cm_request(0x06, Some(&subpara_cred(&carol_id)), &TOKEN),
        &mut out,
    )
    .unwrap();
    assert!(!rp_present(&mut fs, &mut state, &other));
}

/// getInfo's `encCredStoreState` (0x1E) is only worth anything if the tag under it
/// moves on **every** change to the discoverable set — a platform that trusts a
/// stale tag keeps a cache the device has already invalidated. This drives the real
/// commands rather than the renewal helper: it being correct says nothing about
/// whether the three host paths call it. The on-device delete is the fourth path and
/// has its own test, in `passkeys_tests.rs`.
#[test]
fn every_credential_mutation_moves_the_store_tag() {
    use crate::credential::cred_store_state;

    let (mut fs, mut rng) = setup();
    let empty = cred_store_state(&mut fs).unwrap();
    assert_ne!(empty, [0u8; 16], "a new store is not zero");

    let (id_a, ..) = register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    let after_create = cred_store_state(&mut fs).unwrap();
    assert_ne!(after_create, empty, "makeCredential must move the tag");

    let mut state = armed(PERM_CM);
    let mut out = [0u8; 512];

    // A read is not a change: enumerating must leave the tag exactly where it was.
    let rp_hash = sha256(b"example.com");
    run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&rp_hash)), &TOKEN),
        &mut out,
    )
    .unwrap();
    assert_eq!(
        cred_store_state(&mut fs).unwrap(),
        after_create,
        "enumerateCredentials changed nothing and must say so"
    );

    run(
        &mut fs,
        &mut state,
        &cm_request(
            0x07,
            Some(&subpara_update(&id_a, &[1, 1], "alice2", "Alice Two")),
            &TOKEN,
        ),
        &mut out,
    )
    .unwrap();
    let after_update = cred_store_state(&mut fs).unwrap();
    assert_ne!(
        after_update, after_create,
        "updateUserInformation leaves the slot count alone, so nothing but the tag reports it"
    );

    run(
        &mut fs,
        &mut state,
        &cm_request(0x06, Some(&subpara_cred(&id_a)), &TOKEN),
        &mut out,
    )
    .unwrap();
    assert_ne!(
        cred_store_state(&mut fs).unwrap(),
        after_update,
        "deleteCredential must move the tag"
    );
}

/// The tag must be *stored*, not counted in RAM. `Fs::write_gen` — the candidate the
/// plan named — restarts at zero on every boot, so a store that changed across a
/// replug would read as unchanged and a platform would keep a cache the device had
/// already invalidated. A remount is that boot: the tag is read back by a filesystem
/// that has never seen the write.
#[test]
fn the_store_tag_survives_a_remount() {
    use crate::credential::cred_store_state;

    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    let live = cred_store_state(&mut fs).unwrap();
    assert_ne!(live, [0u8; 16]);

    let mut fs = Fs::new(fs.into_storage());
    crate::tests::uv_optional(&mut fs);
    assert_eq!(
        cred_store_state(&mut fs).unwrap(),
        live,
        "power is what a platform's cache has to survive"
    );
}

/// A refused mutation must not leave the tag where a successful one would have — but
/// it may move it, and that is the direction to be wrong in: the tag is renewed
/// ahead of the change it describes, so what a failure (or a power cut) leaves is a
/// tag that over-reports. The platform re-enumerates once; the alternative is a
/// cache nothing corrects.
#[test]
fn a_refused_delete_never_under_reports() {
    use crate::credential::cred_store_state;

    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    let before = cred_store_state(&mut fs).unwrap();
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 256];
    let bogus = [0u8; CRED_RESIDENT_LEN];
    assert_eq!(
        run(
            &mut fs,
            &mut state,
            &cm_request(0x06, Some(&subpara_cred(&bogus)), &TOKEN),
            &mut out
        ),
        Err(CtapError::NoCredentials)
    );
    // It never reached the renewal — the lookup refused first — so the tag stands: a
    // refused change claims no change.
    assert_eq!(cred_store_state(&mut fs).unwrap(), before);
}

#[test]
fn delete_unknown_credential_is_no_credentials() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "a");
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 256];
    let bogus = [0u8; CRED_RESIDENT_LEN];
    assert_eq!(
        run(
            &mut fs,
            &mut state,
            &cm_request(0x06, Some(&subpara_cred(&bogus)), &TOKEN),
            &mut out
        ),
        Err(CtapError::NoCredentials)
    );
}

#[test]
fn update_user_changes_name() {
    let (mut fs, mut rng) = setup();
    let (id_a, ..) = register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 512];

    // Update alice's name (same user id).
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(
            0x07,
            Some(&subpara_update(&id_a, &[1, 1], "alice2", "Alice Two")),
            &TOKEN,
        ),
        &mut out,
    )
    .unwrap();
    assert_eq!(n, 0);

    // Re-enumerate: still one cred for the rp, with the new name.
    let rp_hash = sha256(b"example.com");
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&rp_hash)), &TOKEN),
        &mut out,
    )
    .unwrap();
    let name = cred_user_name(&out[..n]);
    assert_eq!(name, "alice2");
}

#[test]
fn update_user_id_mismatch_rejected() {
    let (mut fs, mut rng) = setup();
    let (id_a, ..) = register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 256];
    // A wrong user id → InvalidParameter. The credential's id is [1, 1], so
    // this also pins that a PREFIX ([1]) and the EMPTY id no longer match
    // (they did under the old min-length compare).
    for wrong in [&[9, 9][..], &[1][..], &[][..]] {
        assert_eq!(
            run(
                &mut fs,
                &mut state,
                &cm_request(0x07, Some(&subpara_update(&id_a, wrong, "x", "y")), &TOKEN),
                &mut out
            ),
            Err(CtapError::InvalidParameter),
            "user id {wrong:?} must be rejected"
        );
    }
}

#[test]
fn update_preserves_credential_id_then_deletes() {
    // CTAP2.1 §6.8.5: updateUserInformation must NOT change the credentialId.
    // Regression for conformance CredMgmt-UpdateAndDelete P-2 — the reseal used
    // to rotate the stored resident id, so a later deleteCredential with the
    // platform's (original) id returned NO_CREDENTIALS.
    let (mut fs, mut rng) = setup();
    let (id, ..) = register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 512];
    let rp_hash = sha256(b"example.com");

    // Update the user info (same user id, new name + displayName).
    run(
        &mut fs,
        &mut state,
        &cm_request(
            0x07,
            Some(&subpara_update(&id, &[1, 1], "alice2", "Alice Two")),
            &TOKEN,
        ),
        &mut out,
    )
    .unwrap();

    // enumerateCredentials still reports the SAME credentialId (and new name).
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&rp_hash)), &TOKEN),
        &mut out,
    )
    .unwrap();
    assert_eq!(
        enumerated_cred_id(&out[..n]),
        id,
        "credentialId must be stable across update"
    );
    assert_eq!(cred_user_name(&out[..n]), "alice2");

    // deleteCredential with the ORIGINAL id now succeeds (was NO_CREDENTIALS).
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x06, Some(&subpara_cred(&id)), &TOKEN),
        &mut out,
    )
    .unwrap();
    assert_eq!(n, 0);
    assert_eq!(metadata_count(&mut fs, &mut state), 0);
}

// The credentialId (response field 0x07 "id") from an enumerateCredentials
// response, read order-independently.
fn enumerated_cred_id(resp: &[u8]) -> std::vec::Vec<u8> {
    let mut d = Decoder::new(resp);
    let fields = d.map().unwrap().unwrap();
    let mut id = std::vec::Vec::new();
    for _ in 0..fields {
        if d.u8().unwrap() == 7 {
            let m = d.map().unwrap().unwrap();
            for _ in 0..m {
                match d.str().unwrap() {
                    "id" => id = d.bytes().unwrap().to_vec(),
                    _ => {
                        d.skip().unwrap();
                    }
                }
            }
        } else {
            d.skip().unwrap();
        }
    }
    id
}

fn cred_user_name(resp: &[u8]) -> std::string::String {
    let mut d = Decoder::new(resp);
    d.map().unwrap();
    assert_eq!(d.u8().unwrap(), 6);
    let um = d.map().unwrap().unwrap();
    let mut name = std::string::String::new();
    for _ in 0..um {
        match d.str().unwrap() {
            "name" => name = d.str().unwrap().to_string(),
            "id" => {
                d.bytes().unwrap();
            }
            _ => {
                d.skip().unwrap();
            }
        }
    }
    name
}

fn metadata_count(fs: &mut Fs<RamStorage>, state: &mut FidoState) -> u16 {
    let mut out = [0u8; 64];
    let n = run(fs, state, &cm_request(0x01, None, &TOKEN), &mut out).unwrap();
    let mut d = Decoder::new(&out[..n]);
    d.map().unwrap();
    d.u8().unwrap();
    d.u16().unwrap()
}

fn rp_present(fs: &mut Fs<RamStorage>, state: &mut FidoState, rp_hash: &[u8; 32]) -> bool {
    let mut out = [0u8; 256];
    run(
        fs,
        state,
        &cm_request(0x04, Some(&subpara_rpidhash(rp_hash)), &TOKEN),
        &mut out,
    )
    .is_ok()
}

#[test]
fn missing_param_is_puat_required() {
    let mut fs = Fs::new(RamStorage::new());
    crate::tests::uv_optional(&mut fs);
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 64];
    // {1: 1} — getCredsMetadata with no pinUvAuthParam.
    assert_eq!(
        run(&mut fs, &mut state, &[0xA1, 0x01, 0x01], &mut out),
        Err(CtapError::PuatRequired)
    );
}

#[test]
fn bad_mac_rejected() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "a");
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 64];
    // MAC under the wrong token → PinAuthInvalid.
    assert_eq!(
        run(
            &mut fs,
            &mut state,
            &cm_request(0x01, None, &[0x11; 32]),
            &mut out
        ),
        Err(CtapError::PinAuthInvalid)
    );
}

#[test]
fn without_cm_permission_rejected() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "a");
    // A token without the cm permission.
    let mut state = armed(crate::state::PERM_MC);
    let mut out = [0u8; 64];
    assert_eq!(
        run(
            &mut fs,
            &mut state,
            &cm_request(0x01, None, &TOKEN),
            &mut out
        ),
        Err(CtapError::PinAuthInvalid)
    );
}

#[test]
fn enumerate_rps_empty_is_no_credentials() {
    let (mut fs, _rng) = setup();
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 64];
    assert_eq!(
        run(
            &mut fs,
            &mut state,
            &cm_request(0x02, None, &TOKEN),
            &mut out
        ),
        Err(CtapError::NoCredentials)
    );
}

#[test]
fn get_next_without_begin_is_not_allowed() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "a");
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 64];
    // getNextRP / getNextCredential with no prior Begin → NotAllowed.
    assert_eq!(
        run(&mut fs, &mut state, &cm_next(0x03), &mut out),
        Err(CtapError::NotAllowed)
    );
    assert_eq!(
        run(&mut fs, &mut state, &cm_next(0x05), &mut out),
        Err(CtapError::NotAllowed)
    );
}

// Does any live EF_RP record contain `needle` in its raw at-rest bytes?
fn rp_flash_has(fs: &mut Fs<RamStorage>, needle: &[u8]) -> bool {
    let mut occupied = [false; MAX_RESIDENT_CREDENTIALS as usize];
    slot_map(fs, EF_RP, &mut occupied);
    let mut buf = [0u8; 256];
    for i in 0..MAX_RESIDENT_CREDENTIALS {
        if !occupied[i as usize] {
            continue;
        }
        if let Some(n) = fs.read(EF_RP + i, &mut buf) {
            let n = n.min(buf.len());
            if buf[..n].windows(needle.len()).any(|w| w == needle) {
                return true;
            }
        }
    }
    false
}

#[test]
fn rp_domain_sealed_on_flash() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    // The rpId domain must not survive in cleartext in the EF_RP record...
    assert!(
        !rp_flash_has(&mut fs, b"example.com"),
        "rpId domain leaked in cleartext on flash"
    );
    // ...but enumerateRPs still round-trips it to the host.
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 256];
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x02, None, &TOKEN),
        &mut out,
    )
    .unwrap();
    let (id, hash, _) = parse_rp(&out[..n], true);
    assert_eq!(id, "example.com");
    assert_eq!(hash, sha256(b"example.com"));
}

#[test]
fn legacy_plaintext_rp_migrates_and_stays_usable() {
    let (mut fs, _rng) = setup();
    // A pre-migration EF_RP record: count(1) ‖ rpIdHash(32) ‖ cleartext domain.
    let hash = sha256(b"example.com");
    let mut rec = std::vec::Vec::new();
    rec.push(1u8);
    rec.extend_from_slice(&hash);
    rec.extend_from_slice(b"example.com");
    fs.put(EF_RP, &rec).unwrap();
    assert!(rp_flash_has(&mut fs, b"example.com"));

    // Boot migration boxes the cleartext domain in place.
    crate::credential::migrate_rp_seal(&dev(), &mut fs);
    assert!(
        !rp_flash_has(&mut fs, b"example.com"),
        "migration left the rpId domain in cleartext"
    );
    // The count byte survives the re-box.
    let mut buf = [0u8; 256];
    let n = fs.read(EF_RP, &mut buf).unwrap();
    assert_eq!(buf[0], 1);
    assert_eq!(buf[1..RP_PREFIX], hash[..]);

    // enumerateRPs still recovers the original domain.
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 256];
    let n2 = run(
        &mut fs,
        &mut state,
        &cm_request(0x02, None, &TOKEN),
        &mut out,
    )
    .unwrap();
    let (id, h, _) = parse_rp(&out[..n2], true);
    assert_eq!(id, "example.com");
    assert_eq!(h, hash);

    // Idempotent: a second pass is a no-op and the record stays usable.
    let before = buf[..n.min(buf.len())].to_vec();
    crate::credential::migrate_rp_seal(&dev(), &mut fs);
    let m = fs.read(EF_RP, &mut buf).unwrap();
    assert_eq!(
        &buf[..m.min(buf.len())],
        &before[..],
        "migration not idempotent"
    );
}

/// The collapsing probe in [`crate::credential::migrate_rp_seal`], priced. A faulted
/// EF_RP read drops that rp out of THIS boot's pass and nothing else: the arm writes
/// no record, latches no flag and consumes no defaulted value, and the pass runs
/// again unconditionally on the next boot (`firmware/src/main.rs`), which seals it.
/// The cost is one more boot of a domain that was already in cleartext — a repeated
/// repair, which is where `Fs::try_read`'s policy leaves the collapsing probe. A
/// `try_*` twin would be inert: a pass that cannot read the record cannot re-box it
/// either, and turning the skip into an early return would strand every rp BEHIND
/// the faulted one in cleartext too — which is what the middle assertion pins.
#[test]
fn a_faulted_migration_probe_costs_one_boot_not_the_seal() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    crate::tests::uv_optional(&mut fs);
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    // Two pre-migration records: count(1) ‖ rpIdHash(32) ‖ cleartext domain.
    let legacy = |domain: &str| {
        let mut rec = std::vec::Vec::new();
        rec.push(1u8);
        rec.extend_from_slice(&sha256(domain.as_bytes()));
        rec.extend_from_slice(domain.as_bytes());
        rec
    };
    fs.put(EF_RP, &legacy("example.com")).unwrap();
    fs.put(EF_RP + 1, &legacy("other.example")).unwrap();
    // Read the MEDIUM, not the cache: what a flash dump would still show.
    let in_cleartext = |fid: u16, domain: &str| {
        medium
            .value(fid)
            .is_some_and(|v| v.windows(domain.len()).any(|w| w == domain.as_bytes()))
    };
    assert!(
        in_cleartext(EF_RP, "example.com") && in_cleartext(EF_RP + 1, "other.example"),
        "control: both domains start in cleartext"
    );

    // The faulted boot.
    medium.stick(Some(EF_RP));
    crate::credential::migrate_rp_seal(&dev(), &mut fs);
    medium.stick(None);
    assert!(
        in_cleartext(EF_RP, "example.com"),
        "control: the record the pass could not read is the one left unsealed"
    );
    assert!(
        !in_cleartext(EF_RP + 1, "other.example"),
        "the pass stopped on the fault, leaving every rp behind it in cleartext"
    );

    // The next boot runs the same pass with no fault.
    crate::credential::migrate_rp_seal(&dev(), &mut fs);
    assert!(
        !in_cleartext(EF_RP, "example.com"),
        "a faulted probe left the rpId domain in cleartext PERMANENTLY — the boot \
         pass never came back for it"
    );
}

// updateUserInformation must reseal a ceiling-sized box. The registered box
// (195-byte rpId, 64-byte uid, max credBlob — sized so the UPDATED box stays
// inside CRED_BOX_MAX) plus 64-byte updated names crosses the OLD 512-byte
// reseal buffer — updates on such credentials used to fail NotAllowed while
// smaller ones worked.
#[test]
fn update_user_reseals_near_ceiling_box() {
    let (mut fs, mut rng) = setup();
    let rp = "a".repeat(191) + ".com";
    let uid = [0x42u8; 64];

    // Resident makeCredential with a credBlob (register() has no ext support).
    let mut buf = [0u8; 1024];
    let n = {
        let mut e = Encoder::new(Cursor::new(&mut buf[..]));
        e.map(6).unwrap();
        e.u8(1).unwrap().bytes(&CDH).unwrap();
        e.u8(2).unwrap().map(1).unwrap();
        e.str("id").unwrap().str(&rp).unwrap();
        e.u8(3).unwrap().map(2).unwrap();
        e.str("id").unwrap().bytes(&uid).unwrap();
        e.str("name").unwrap().str("a").unwrap();
        e.u8(4).unwrap().array(1).unwrap().map(2).unwrap();
        e.str("alg").unwrap().i64(ALG_ES256).unwrap();
        e.str("type").unwrap().str("public-key").unwrap();
        e.u8(6).unwrap().map(1).unwrap();
        e.str("credBlob").unwrap().bytes(&[0x5A; 127]).unwrap();
        e.u8(7).unwrap().map(1).unwrap();
        e.str("rk").unwrap().bool(true).unwrap();
        e.writer().position()
    };
    let mut out = [0u8; 2048];
    let mut state = FidoState::new();
    let id_a = {
        let mut presence = crate::AlwaysConfirm;
        let mut ctx = Ctx {
            presence: &mut presence,
            dev: dev(),
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            now_ms: 10,
        };
        let n = make_credential(&mut ctx, &buf[..n], &mut out).unwrap();
        parse_mc(&out[..n]).0
    };

    // A MAXIMAL legal update — 64-byte name/displayName alongside the 64-byte
    // uid and 42-byte credId: the resealed box exceeds 512 AND the raw
    // subCommandParams exceed the old 256-byte MAX_RAW_SUBPARA (which rejected
    // exactly this request with RequestTooLarge).
    let new_name = "u".repeat(64);
    let mut sp = [0u8; 512];
    let n = {
        let mut e = Encoder::new(Cursor::new(&mut sp[..]));
        e.map(2).unwrap();
        e.u8(2).unwrap().map(2).unwrap();
        e.str("id").unwrap().bytes(&id_a).unwrap();
        e.str("type").unwrap().str("public-key").unwrap();
        e.u8(3).unwrap().map(3).unwrap();
        e.str("id").unwrap().bytes(&uid).unwrap();
        e.str("name").unwrap().str(&new_name).unwrap();
        e.str("displayName").unwrap().str(&new_name).unwrap();
        e.writer().position()
    };
    let subpara = sp[..n].to_vec();
    assert!(
        subpara.len() > 256 && subpara.len() <= MAX_RAW_SUBPARA,
        "subpara must cross the old cap (len {})",
        subpara.len()
    );

    let mut state = armed(PERM_CM);
    let mut out = [0u8; 1024];
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x07, Some(&subpara), &TOKEN),
        &mut out,
    )
    .unwrap();
    assert_eq!(n, 0);

    // Re-enumerate: the credential carries the updated name.
    let rp_hash = sha256(rp.as_bytes());
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&rp_hash)), &TOKEN),
        &mut out,
    )
    .unwrap();
    assert_eq!(cred_user_name(&out[..n]), new_name);
}

// A resident credential at the DNS rpId ceiling (253 bytes). Its EF_RP
// bookkeeping record is RP_PREFIX + iv + rpId + tag = 314 bytes — the old
// RP_REC_MAX = 256 failed this create with KeyStoreFull while the same rpId
// registered fine non-resident. enumerateRPs proves the record (and its boxed
// rpId) round-trips.
#[test]
fn resident_rp_id_at_dns_max_registers() {
    let (mut fs, mut rng) = setup();
    let rp = "a".repeat(249) + ".com";
    register(&mut fs, &mut rng, &rp, &[7, 7], "ceil");

    let mut state = armed(PERM_CM);
    let mut out = [0u8; 512];
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x02, None, &TOKEN),
        &mut out,
    )
    .unwrap();
    let (id, hash, total) = parse_rp(&out[..n], true);
    assert_eq!(id, rp);
    assert_eq!(hash, sha256(rp.as_bytes()));
    assert_eq!(total, Some(1));
}

// updateUserInformation on the MAXIMAL box: a resident cred at DNS-max rpId
// with a 127-byte credBlob and EMPTY names creates small, then a 64+64-byte
// name update reseals it to ~670-748 bytes. This is the case the old 640
// reseal buffer rejected (NotAllowed) even though create succeeded.
#[test]
fn update_user_reseals_maximal_box() {
    let (mut fs, mut rng) = setup();
    let rp = "a".repeat(249) + ".com"; // 253, DNS max
    let uid = [0x42u8; 64];

    let mut buf = [0u8; 1024];
    let n = {
        let mut e = Encoder::new(Cursor::new(&mut buf[..]));
        e.map(6).unwrap();
        e.u8(1).unwrap().bytes(&CDH).unwrap();
        e.u8(2).unwrap().map(1).unwrap();
        e.str("id").unwrap().str(&rp).unwrap();
        e.u8(3).unwrap().map(1).unwrap();
        e.str("id").unwrap().bytes(&uid).unwrap(); // no name → small create box
        e.u8(4).unwrap().array(1).unwrap().map(2).unwrap();
        e.str("alg").unwrap().i64(ALG_ES256).unwrap();
        e.str("type").unwrap().str("public-key").unwrap();
        e.u8(6).unwrap().map(1).unwrap();
        e.str("credBlob").unwrap().bytes(&[0x5A; 127]).unwrap();
        e.u8(7).unwrap().map(1).unwrap();
        e.str("rk").unwrap().bool(true).unwrap();
        e.writer().position()
    };
    let mut out = [0u8; 2048];
    let mut state = FidoState::new();
    let id_a = {
        let mut presence = crate::AlwaysConfirm;
        let mut ctx = Ctx {
            presence: &mut presence,
            dev: dev(),
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            now_ms: 10,
        };
        let n = make_credential(&mut ctx, &buf[..n], &mut out).unwrap();
        parse_mc(&out[..n]).0
    };

    let new_name = "u".repeat(64);
    let mut sp = [0u8; 512];
    let n = {
        let mut e = Encoder::new(Cursor::new(&mut sp[..]));
        e.map(2).unwrap();
        e.u8(2).unwrap().map(2).unwrap();
        e.str("id").unwrap().bytes(&id_a).unwrap();
        e.str("type").unwrap().str("public-key").unwrap();
        e.u8(3).unwrap().map(3).unwrap();
        e.str("id").unwrap().bytes(&uid).unwrap();
        e.str("name").unwrap().str(&new_name).unwrap();
        e.str("displayName").unwrap().str(&new_name).unwrap();
        e.writer().position()
    };
    let subpara = sp[..n].to_vec();

    let mut state = armed(PERM_CM);
    let mut out = [0u8; 1024];
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x07, Some(&subpara), &TOKEN),
        &mut out,
    )
    .unwrap();
    assert_eq!(n, 0);

    let rp_hash = sha256(rp.as_bytes());
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&rp_hash)), &TOKEN),
        &mut out,
    )
    .unwrap();
    assert_eq!(cred_user_name(&out[..n]), new_name);
}

// A getAssertion over allowList=[id] must sign authData‖clientDataHash under the
// ECDSA public key (x, y). Proves the signing key is the one makeCredential
// issued — used before AND after an updateUserInformation reseal.
fn assert_ga_signs_under(fs: &mut Fs<RamStorage>, id: &[u8], x: &[u8; 32], y: &[u8; 32]) {
    use p256::Sec1Point;
    use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
    let mut buf = [0u8; 256];
    let req = {
        let mut e = Encoder::new(Cursor::new(&mut buf[..]));
        e.map(3).unwrap();
        e.u8(1).unwrap().str("example.com").unwrap();
        e.u8(2).unwrap().bytes(&CDH).unwrap();
        e.u8(3).unwrap().array(1).unwrap().map(2).unwrap();
        e.str("type").unwrap().str("public-key").unwrap();
        e.str("id").unwrap().bytes(id).unwrap();
        e.writer().position()
    };
    let mut out = [0u8; 1024];
    let mut st = FidoState::new();
    let mut rng = SeqRng(7);
    let n = {
        let mut presence = crate::AlwaysConfirm;
        let mut ctx = Ctx {
            presence: &mut presence,
            dev: dev(),
            fs,
            rng: &mut rng,
            state: &mut st,
            now_ms: 20,
        };
        crate::getassertion::get_assertion(&mut ctx, &buf[..req], &mut out).unwrap()
    };
    let mut d = Decoder::new(&out[..n]);
    d.map().unwrap();
    assert_eq!(d.u8().unwrap(), 1);
    d.skip().unwrap(); // {id, type}
    assert_eq!(d.u8().unwrap(), 2);
    let ad = d.bytes().unwrap().to_vec();
    assert_eq!(d.u8().unwrap(), 3);
    let sig = d.bytes().unwrap().to_vec();
    let pt = Sec1Point::from_bytes(&crate::ec::sec1_uncompressed(x, y)).unwrap();
    let vk = VerifyingKey::from_sec1_point(&pt).unwrap();
    let mut signed = ad;
    signed.extend_from_slice(&CDH);
    vk.verify(&signed, &Signature::from_der(&sig).unwrap())
        .expect("assertion verifies under the original credential key");
}

// The largeBlobKey (enumerate field 0x0B) of an enumerateCredentials response.
#[cfg(not(feature = "largeblob-ext"))]
fn enum_largeblobkey(resp: &[u8]) -> Option<std::vec::Vec<u8>> {
    let mut d = Decoder::new(resp);
    let fields = d.map().unwrap().unwrap();
    let mut lbk = None;
    for _ in 0..fields {
        if d.u8().unwrap() == 0x0B {
            lbk = Some(d.bytes().unwrap().to_vec());
        } else {
            d.skip().unwrap();
        }
    }
    lbk
}

// #3 end to end: updateUserInformation used to reseal the box and rotate its
// box-derived signing key, so the RP's stored pubkey stopped verifying. v2
// credentials key off the stable resident id — makeCredential's pubkey,
// enumerateCredentials' pubkey and getAssertion's signing key all stay put across
// the reseal.
#[test]
fn update_preserves_signing_key_end_to_end() {
    let (mut fs, mut rng) = setup();
    let (id, x, y) = register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    assert_ne!(
        &id[4..8],
        b"\xf1\xd0\x02\x03",
        "new resident id is prefix-free v4"
    );
    let rp_hash = sha256(b"example.com");

    // Before the update, getAssertion already signs under the registered key.
    assert_ga_signs_under(&mut fs, &id, &x, &y);

    // updateUserInformation reseals the box (fresh IV → new box).
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 512];
    run(
        &mut fs,
        &mut state,
        &cm_request(
            0x07,
            Some(&subpara_update(&id, &[1, 1], "alice2", "Alice Two")),
            &TOKEN,
        ),
        &mut out,
    )
    .unwrap();

    // enumerateCredentials reports the SAME pubkey after the reseal.
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&rp_hash)), &TOKEN),
        &mut out,
    )
    .unwrap();
    let (_uid, x2, y2, _t) = parse_cred(&out[..n], true);
    assert_eq!((x2, y2), (x, y), "enumerate pubkey stable across update");

    // And getAssertion STILL signs under the original key (the actual fix).
    assert_ga_signs_under(&mut fs, &id, &x, &y);
}

// The largeBlobKey likewise survives the reseal (v2 keys off the stable id).
// The CTAP 2.1 large-blob design, which a `largeblob-ext` build withdraws
// wholesale (§12.4: "Authenticators MUST NOT support both extensions").
#[cfg(not(feature = "largeblob-ext"))]
#[test]
fn update_preserves_largeblobkey() {
    let (mut fs, mut rng) = setup();
    let rp_hash = sha256(b"example.com");
    // register() offers no extensions, so build a resident cred with largeBlobKey.
    let mut buf = [0u8; 512];
    let req = {
        let mut e = Encoder::new(Cursor::new(&mut buf[..]));
        e.map(6).unwrap();
        e.u8(1).unwrap().bytes(&CDH).unwrap();
        e.u8(2)
            .unwrap()
            .map(1)
            .unwrap()
            .str("id")
            .unwrap()
            .str("example.com")
            .unwrap();
        e.u8(3).unwrap().map(2).unwrap();
        e.str("id").unwrap().bytes(&[8, 8]).unwrap();
        e.str("name").unwrap().str("a").unwrap();
        e.u8(4).unwrap().array(1).unwrap().map(2).unwrap();
        e.str("alg").unwrap().i64(ALG_ES256).unwrap();
        e.str("type").unwrap().str("public-key").unwrap();
        e.u8(6).unwrap().map(1).unwrap();
        e.str("largeBlobKey").unwrap().bool(true).unwrap();
        e.u8(7)
            .unwrap()
            .map(1)
            .unwrap()
            .str("rk")
            .unwrap()
            .bool(true)
            .unwrap();
        e.writer().position()
    };
    let mut out = [0u8; 1024];
    {
        let mut state = FidoState::new();
        let mut presence = crate::AlwaysConfirm;
        let mut ctx = Ctx {
            presence: &mut presence,
            dev: dev(),
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            now_ms: 10,
        };
        make_credential(&mut ctx, &buf[..req], &mut out).unwrap();
    }
    let mut state = armed(PERM_CM);

    // enumerate → capture id + largeBlobKey (0x0B).
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&rp_hash)), &TOKEN),
        &mut out,
    )
    .unwrap();
    let id = enumerated_cred_id(&out[..n]);
    let lbk0 = enum_largeblobkey(&out[..n]);
    assert!(lbk0.is_some(), "largeBlobKey present");

    // updateUserInformation, then re-enumerate: same largeBlobKey.
    run(
        &mut fs,
        &mut state,
        &cm_request(
            0x07,
            Some(&subpara_update(&id, &[8, 8], "a2", "A Two")),
            &TOKEN,
        ),
        &mut out,
    )
    .unwrap();
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&rp_hash)), &TOKEN),
        &mut out,
    )
    .unwrap();
    let lbk1 = enum_largeblobkey(&out[..n]);
    assert_eq!(
        lbk0, lbk1,
        "largeBlobKey stable across updateUserInformation"
    );
}

// ---- enumerateCredentials RP index (slot→rpId-hash-prefix fast path) ----

/// A `Storage` that counts `read` calls, so a test can assert the enumeration
/// reads the store O(creds) times, not O(rps·creds).
struct CountingStorage {
    inner: RamStorage,
    reads: std::rc::Rc<std::cell::Cell<usize>>,
}
impl Storage for CountingStorage {
    fn read(&mut self, fid: u16, buf: &mut [u8]) -> Option<usize> {
        self.reads.set(self.reads.get() + 1);
        self.inner.read(fid, buf)
    }
    fn write(&mut self, fid: u16, data: &[u8]) -> cfbk_sdk::error::Result<()> {
        self.inner.write(fid, data)
    }
    fn remove(&mut self, fid: u16) -> cfbk_sdk::error::Result<()> {
        self.inner.remove(fid)
    }
    fn size(&mut self, fid: u16) -> Option<usize> {
        self.inner.size(fid)
    }
    fn for_each_key(&mut self, f: &mut dyn FnMut(u16)) -> bool {
        self.inner.for_each_key(f)
    }
}

fn register_into<S: Storage>(fs: &mut Fs<S>, rng: &mut SeqRng, rp: &str, uid: &[u8], name: &str) {
    crate::tests::uv_optional(fs);
    let mut out = [0u8; 1024];
    let mut state = FidoState::new();
    let mut presence = crate::AlwaysConfirm;
    let mut ctx = Ctx {
        presence: &mut presence,
        dev: dev(),
        fs,
        rng,
        state: &mut state,
        now_ms: 10,
    };
    make_credential(&mut ctx, &mc_request(rp, uid, name), &mut out).unwrap();
}

fn run_into<S: Storage>(
    fs: &mut Fs<S>,
    state: &mut FidoState,
    req: &[u8],
    out: &mut [u8],
) -> CtapResult {
    let mut rng = command_rng(fs);
    let mut presence = crate::AlwaysConfirm;
    let mut ctx = Ctx {
        presence: &mut presence,
        dev: dev(),
        fs,
        rng: &mut rng,
        state,
        now_ms: 100,
    };
    cred_mgmt(&mut ctx, req, out)
}

#[test]
fn enumerate_credentials_many_distinct_rps_each_returns_its_own() {
    // The worst case for the index: N distinct rps, one credential each. Every
    // credential must still be found exactly once under its own rp.
    let (mut fs, mut rng) = setup();
    const N: usize = 40;
    let mut hashes = std::vec::Vec::new();
    for i in 0..N {
        let rp = std::format!("rp{i:04}.example");
        register(&mut fs, &mut rng, &rp, &[i as u8, 0], "u");
        hashes.push(sha256(rp.as_bytes()));
    }
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 512];
    for h in &hashes {
        let n = run(
            &mut fs,
            &mut state,
            &cm_request(0x04, Some(&subpara_rpidhash(h)), &TOKEN),
            &mut out,
        )
        .unwrap();
        assert_eq!(parse_cred(&out[..n], true).3, Some(1));
        // Exactly one credential for this rp — no next.
        assert_eq!(
            run(&mut fs, &mut state, &cm_next(0x05), &mut out),
            Err(CtapError::NotAllowed)
        );
    }
}

#[test]
fn enumerate_credentials_index_refreshes_after_a_write() {
    // A credential added AFTER the index was built (in a prior enumerate) must be
    // found — `Fs::write_gen` has to invalidate the cached index.
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "aaa.example", &[1], "a");
    register(&mut fs, &mut rng, "bbb.example", &[2], "b");
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 512];
    let h_aaa = sha256(b"aaa.example");
    // Build the index by enumerating aaa.
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&h_aaa)), &TOKEN),
        &mut out,
    )
    .unwrap();
    assert_eq!(parse_cred(&out[..n], true).3, Some(1));

    // New rp added after the index was built → must be visible.
    register(&mut fs, &mut rng, "ccc.example", &[3], "c");
    let h_ccc = sha256(b"ccc.example");
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&h_ccc)), &TOKEN),
        &mut out,
    )
    .unwrap();
    assert_eq!(
        parse_cred(&out[..n], true).3,
        Some(1),
        "credential added after the index was built must be found"
    );

    // A second credential under an existing rp bumps that rp's count.
    register(&mut fs, &mut rng, "aaa.example", &[9], "a2");
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&h_aaa)), &TOKEN),
        &mut out,
    )
    .unwrap();
    assert_eq!(parse_cred(&out[..n], true).3, Some(2));
}

#[test]
fn enumerate_credentials_reads_are_linear_not_quadratic() {
    // N distinct rps × 1 credential. With the index the store is read ~O(N) times
    // (one build pass + one confirmed read per rp); the pre-index code re-read all
    // N slots on each of the N per-rp Begins, i.e. ~N² reads.
    let reads = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let mut fs = Fs::new(CountingStorage {
        inner: RamStorage::new(),
        reads: reads.clone(),
    });
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    const N: usize = 32;
    // Reads per rp the linear path may spend. The bound is `PER_RP * N`, and it
    // separates linear from quadratic only while it stays under what the pre-index
    // path actually COSTS — `N * N + N`, measured with the index and the prefix skip
    // deleted, not the `N * N` the message below rounds it to. At N = 7 the two are
    // equal at 56 and the regression walks through; at N = 8 it is 72 vs 64 and dies.
    const PER_RP: usize = 8;
    const _: () = assert!(
        PER_RP * N < N * N + N,
        "the pass bound reaches the pre-index cost, so a quadratic regression fits inside it"
    );
    let mut hashes = std::vec::Vec::new();
    for i in 0..N {
        let rp = std::format!("rp{i:04}.example");
        register_into(&mut fs, &mut rng, &rp, &[i as u8, 0], "u");
        hashes.push(sha256(rp.as_bytes()));
    }
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 512];
    reads.set(0);
    for h in &hashes {
        run_into(
            &mut fs,
            &mut state,
            &cm_request(0x04, Some(&subpara_rpidhash(h)), &TOKEN),
            &mut out,
        )
        .unwrap();
    }
    let total = reads.get();
    assert!(
        total <= PER_RP * N,
        "enumerateCredentials read the store {total} times for N={N} rps; \
         expected ~O(N), quadratic (pre-index) would be ~{}",
        N * N
    );
}

/// CTAP 2.2 §6.8.2/.3/.4: the three read subcommands verify the persistent token
/// before the session one, so a platform holding a `pcmr` grant enumerates with no
/// session token at all — here from a freshly booted `FidoState`, which is what
/// makes the grant worth persisting.
#[test]
fn persistent_token_authorizes_the_reads_after_a_power_cycle() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "a");
    let ppuat = grant_pcmr(&mut fs, &mut rng);
    let rp_hash = sha256(b"example.com");
    let subpara = subpara_rpidhash(&rp_hash);

    let mut state = FidoState::new();
    let mut out = [0u8; 512];
    for (subcmd, sp) in [
        (0x01u8, None),
        (0x02, None),
        (0x04, Some(subpara.as_slice())),
    ] {
        assert!(
            run(
                &mut fs,
                &mut state,
                &cm_request(subcmd, sp, &ppuat),
                &mut out
            )
            .is_ok(),
            "subcommand {subcmd:#04x} must accept the persistent token"
        );
    }
    assert_eq!(state.paut.permissions, 0, "no session token was involved");
}

/// …but not past the PIN that granted it. A build whose wipe still deferred
/// `EF_PAUTHTOKEN` alongside `EF_PIN` could take the PIN and lose power before the
/// grant; `clientpin.rs` clears such a leftover when a PIN is next established, which
/// an owner carrying on with a touch-only key never does. The old holder would go on
/// reading the credential directory — rp ids, credential ids, user names — of
/// everything registered after the reset. Both wipes revoke the grant with the
/// secrets now (`reset.rs`), so this refusal covers what is already on flash.
#[test]
fn a_persistent_grant_does_not_outlive_its_pin() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "a");
    let ppuat = grant_pcmr(&mut fs, &mut rng);
    let rp_hash = sha256(b"example.com");
    let subpara = subpara_rpidhash(&rp_hash);
    fs.force_delete(EF_PIN).unwrap();

    let mut state = FidoState::new();
    let mut out = [0u8; 512];
    for (subcmd, sp) in [
        (0x01u8, None),
        (0x02, None),
        (0x04, Some(subpara.as_slice())),
    ] {
        assert_eq!(
            run(
                &mut fs,
                &mut state,
                &cm_request(subcmd, sp, &ppuat),
                &mut out
            ),
            Err(CtapError::PinAuthInvalid),
            "subcommand {subcmd:#04x} served a grant that outlived its PIN"
        );
    }
}

/// The permission is *read* only (§6.5.5.7 permissions table): deleteCredential and
/// updateUserInformation never consult the persistent token, so the same MAC that
/// just enumerated is rejected here.
#[test]
fn persistent_token_is_refused_by_the_writers() {
    let (mut fs, mut rng) = setup();
    let (cred_id, ..) = register(&mut fs, &mut rng, "example.com", &[1, 1], "a");
    let ppuat = grant_pcmr(&mut fs, &mut rng);
    let del = subpara_cred(&cred_id);
    let upd = subpara_update(&cred_id, &[1, 1], "a", "A");

    let mut state = FidoState::new();
    let mut out = [0u8; 512];
    for (subcmd, sp) in [(0x06u8, &del), (0x07, &upd)] {
        assert_eq!(
            run(
                &mut fs,
                &mut state,
                &cm_request(subcmd, Some(sp), &ppuat),
                &mut out
            ),
            Err(CtapError::PinAuthInvalid),
            "subcommand {subcmd:#04x} must not accept the persistent token"
        );
    }
}

/// `resetPersistentPinUvAuthToken` (§6.5.4) revokes by deletion: the record's
/// absence is the empty permission set, so the old token stops verifying and the
/// next grant is different bytes.
#[test]
fn clearing_the_persistent_token_revokes_the_grant() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "a");
    let old = grant_pcmr(&mut fs, &mut rng);
    clear_ppuat(&mut fs).unwrap();

    let mut state = FidoState::new();
    let mut out = [0u8; 512];
    assert_eq!(
        run(&mut fs, &mut state, &cm_request(0x02, None, &old), &mut out),
        Err(CtapError::PinAuthInvalid)
    );
    assert_ne!(
        crate::bare(ensure_ppuat(&dev(), &mut fs, &mut rng).unwrap()),
        crate::bare(&old)
    );
}

/// A subcommand this command does not implement. Pinned to a YubiKey 5.7.4,
/// measured cell for cell and stable across runs: INVALID_PARAMETER once a token
/// verifies, PUAT_REQUIRED for every subcommand without one — including the
/// unknown ones, so a stranger cannot enumerate them. §8.1's INVALID_SUBCOMMAND
/// is the spec's answer and neither device gives it.
#[test]
fn undefined_credmgmt_subcommand_matches_a_yubikey() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1, 1], "a");
    let mut out = [0u8; 512];
    for subcmd in [0x00u8, 0x08, 0x7F] {
        let mut state = armed(PERM_CM);
        assert_eq!(
            run(
                &mut fs,
                &mut state,
                &cm_request(subcmd, None, &TOKEN),
                &mut out
            ),
            Err(CtapError::InvalidParameter),
            "credMgmt subcommand {subcmd:#04x} with a token"
        );
        // No token: the auth gate answers first, undefined subcommand or not.
        let mut state = FidoState::new();
        let mut bare = std::vec![0xA1u8, 0x01];
        push_uint(&mut bare, subcmd);
        assert_eq!(
            run(&mut fs, &mut state, &bare, &mut out),
            Err(CtapError::PuatRequired),
            "credMgmt subcommand {subcmd:#04x} without a token"
        );
    }
}

/// The protocol rule again, and both halves of it. A YubiKey 5.7.4 answers
/// INVALID_PARAMETER to `pinUvAuthProtocol: 0` on a request carrying no token at
/// all, and MISSING_PARAMETER when the token is there and the protocol is not —
/// which is the distinction this command used to collapse in both directions.
#[test]
fn the_protocol_is_judged_before_the_token_and_absent_is_not_zero() {
    let mut out = [0u8; 64];
    for proto in [std::vec![0x00u8], std::vec![0x03], std::vec![0x18, 0xFF]] {
        // {1: getCredsMetadata, 3: proto} — no pinUvAuthParam.
        let mut req = std::vec![0xA2, 0x01, 0x01, 0x03];
        req.extend_from_slice(&proto);
        let mut fs = Fs::new(RamStorage::new());
        crate::tests::uv_optional(&mut fs);
        let mut state = armed(PERM_CM);
        assert_eq!(
            run(&mut fs, &mut state, &req, &mut out),
            Err(CtapError::InvalidParameter),
            "protocol {proto:?}"
        );
    }
    // A param with no protocol beside it: the parameter that is missing is the
    // protocol, not the token.
    let mut req = std::vec![0xA2, 0x01, 0x01, 0x04, 0x50];
    req.extend_from_slice(&[0xAA; 16]);
    let mut fs = Fs::new(RamStorage::new());
    crate::tests::uv_optional(&mut fs);
    let mut state = armed(PERM_CM);
    assert_eq!(
        run(&mut fs, &mut state, &req, &mut out),
        Err(CtapError::MissingParameter)
    );
    // Control: neither present is still the token's own code.
    let mut fs = Fs::new(RamStorage::new());
    crate::tests::uv_optional(&mut fs);
    let mut state = armed(PERM_CM);
    assert_eq!(
        run(&mut fs, &mut state, &[0xA1, 0x01, 0x01], &mut out),
        Err(CtapError::PuatRequired)
    );
}

/// `Storage` whose MUTATING ops — `write` and `remove` both — start failing after
/// `budget` successes and never recover: a power cut inside `deleteCredential`,
/// which is two records' worth of them. The registration twin
/// (`credential_tests::FailWriteAfter`) fails writes only; a delete's tear points
/// are removes, and `Fs::delete` interleaves a *swallowed* `EF_META` write with
/// the backend remove, so a write-only budget never lands between the two deletes.
struct TearMutatingAfter {
    inner: RamStorage,
    budget: usize,
}

impl TearMutatingAfter {
    fn spend(&mut self) -> cfbk_sdk::error::Result<()> {
        if self.budget == 0 {
            return Err(cfbk_sdk::error::Error::NoMemory);
        }
        self.budget -= 1;
        Ok(())
    }
}

impl cfbk_fs::Storage for TearMutatingAfter {
    fn read(&mut self, fid: u16, buf: &mut [u8]) -> Option<usize> {
        self.inner.read(fid, buf)
    }
    fn write(&mut self, fid: u16, data: &[u8]) -> cfbk_sdk::error::Result<()> {
        self.spend()?;
        self.inner.write(fid, data)
    }
    fn remove(&mut self, fid: u16) -> cfbk_sdk::error::Result<()> {
        self.spend()?;
        self.inner.remove(fid)
    }
    fn size(&mut self, fid: u16) -> Option<usize> {
        self.inner.size(fid)
    }
    fn for_each_key(&mut self, f: &mut dyn FnMut(u16)) -> bool {
        self.inner.for_each_key(f)
    }
}

/// A torn `deleteCredential` must never strand a live credential whose `EF_RP`
/// entry is already gone: the shipped order deletes `EF_CRED` first, so every
/// tear leaves at worst an orphan RP record — invisible and reclaimed — never an
/// unmanageable credential. Asserted for EVERY mutating-op budget, over a
/// sole-credential RP so `decrement_rp` takes its delete path.
///
/// Co-refutation measured this as the pass's one GAP: the model's
/// `BugDeleteRpBeforeCred` (`NoUnmanageableCredential`, RED at 111 503 states)
/// flipped the order and every host test stayed green — the registration twin
/// tears writes, and no harness tore a delete. This is that harness.
/// The other half of the same slot: an RP with TWO credentials takes
/// `decrement_rp`'s write-back path rather than its delete path, and that `put`
/// is a fourth `EF_RP + j` nothing exercised — the sole-credential tests never
/// reach it, and at one slot the sign would not matter anyway.
#[test]
fn deleting_one_of_two_credentials_writes_back_to_its_own_rp_slot() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "first.example", &[1, 1], "alice");
    register(&mut fs, &mut rng, "second.example", &[2, 2], "bob");
    let (cred_id, ..) = register(&mut fs, &mut rng, "second.example", &[3, 3], "carol");
    let count_before = {
        let mut buf = [0u8; 256];
        let n = fs.read(EF_RP + 1, &mut buf).unwrap();
        assert!(n >= 1);
        buf[0]
    };
    assert!(
        count_before >= 2,
        "the second relying party holds two credentials"
    );

    let mut state = armed(PERM_CM);
    let mut out = [0u8; 256];
    run(
        &mut fs,
        &mut state,
        &cm_request(0x06, Some(&subpara_cred(&cred_id)), &TOKEN),
        &mut out,
    )
    .unwrap();

    let mut buf = [0u8; 256];
    let n = fs
        .read(EF_RP + 1, &mut buf)
        .expect("one credential of two went, so the slot must survive");
    assert_eq!(
        buf[0],
        count_before - 1,
        "the write-back must land on slot 1, decremented by exactly one"
    );
    assert!(n >= 1);
    assert!(fs.has_data(EF_RP), "the first relying party is untouched");
}

/// Every index in `decrement_rp` is `EF_RP + j`, and every one of them survived
/// the suite (the reverse mutation pass, D2): read, delete, nickname-delete and
/// write-back alike could be `EF_RP - j` and nothing noticed. The reason is the
/// same one `formal/scopes.txt` records one layer up — the tests ran at
/// cardinality ONE, where `EF_RP + 0` and `EF_RP - 0` are the same file. So does
/// the match: `m >= RP_PREFIX && hash == wanted` relaxed to `||` matches on
/// LENGTH alone, which at one slot is still the right slot.
///
/// Two relying parties, and the delete must land on the second.
#[test]
fn deleting_a_credential_decrements_its_own_rp_slot_and_no_other() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "first.example", &[1, 1], "alice");
    let (cred_id, ..) = register(&mut fs, &mut rng, "second.example", &[2, 2], "bob");
    assert!(fs.has_data(EF_RP), "slot 0 holds the first relying party");
    assert!(fs.has_data(EF_RP + 1), "slot 1 holds the second");
    let first_before = {
        let mut buf = [0u8; 256];
        let n = fs.read(EF_RP, &mut buf).unwrap();
        buf[..n].to_vec()
    };
    // A device-local nickname on each slot: its delete rides the RP delete and
    // carries the same index, so it needs a second slot to be wrong in.
    fs.put(crate::consts::EF_RPNICK, &[0xAA; 16]).unwrap();
    fs.put(crate::consts::EF_RPNICK + 1, &[0xBB; 16]).unwrap();

    let mut state = armed(PERM_CM);
    let mut out = [0u8; 256];
    run(
        &mut fs,
        &mut state,
        &cm_request(0x06, Some(&subpara_cred(&cred_id)), &TOKEN),
        &mut out,
    )
    .unwrap();

    assert!(
        !fs.has_data(EF_RP + 1),
        "the sole credential of the second relying party went, so its slot must"
    );
    let mut buf = [0u8; 256];
    let n = fs
        .read(EF_RP, &mut buf)
        .expect("slot 0 must still be there");
    assert_eq!(
        &buf[..n],
        &first_before[..],
        "the first relying party's record must be untouched, byte for byte"
    );
    assert!(
        !fs.has_data(crate::consts::EF_RPNICK + 1),
        "the gone relying party's nickname must go with it"
    );
    assert!(
        fs.has_data(crate::consts::EF_RPNICK),
        "and the surviving one must keep its own"
    );
}

#[test]
fn a_torn_delete_never_leaves_a_credential_without_its_rp() {
    let (mut fs, mut rng) = setup();
    let (cred_id, ..) = register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    let base = fs.into_storage();

    let mut saw_torn = false;
    for budget in 0..8 {
        let mut fs = Fs::new(TearMutatingAfter {
            inner: base.clone(),
            budget,
        });
        fs.scan();
        let mut state = armed(PERM_CM);
        let mut out = [0u8; 256];
        let r = run(
            &mut fs,
            &mut state,
            &cm_request(0x06, Some(&subpara_cred(&cred_id)), &TOKEN),
            &mut out,
        );
        if r.is_err() {
            saw_torn = true;
        }
        // Power back on: same medium, fresh caches, no more failures.
        let mut medium = fs.into_storage();
        medium.budget = usize::MAX;
        let mut fs = Fs::new(medium);
        crate::tests::uv_optional(&mut fs);
        fs.scan();
        if fs.has_data(EF_CRED) {
            assert!(
                fs.has_data(EF_RP),
                "budget {budget} left a live credential with no EF_RP record — \
                 unmanageable by every enumeration and revocation surface"
            );
        }
    }
    assert!(saw_torn, "vacuous: no budget tore the delete");
}

/// updateUserInformation rewrites a credential's box, cut at every mutation. The
/// name that comes back is the old one or the new one, and the store-state tag moves
/// BEFORE the record does: a platform that cached the tag re-enumerates after a cut
/// that landed the rewrite, where the other order would leave it holding a name the
/// key no longer has.
#[test]
fn a_torn_update_user_never_changes_a_credential_behind_the_store_state() {
    let before = std::cell::Cell::new(0u128);
    let cred_id = std::cell::RefCell::new(std::vec::Vec::new());
    assert!(!cfbk_fs::cut::sweep_restarts(
        || {
            let (cut, medium) = cfbk_fs::storage::faults::Cut::new();
            let mut fs = Fs::new(cut);
            crate::tests::uv_optional(&mut fs);
            let mut rng = SeqRng(1);
            ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
            let (id, ..) = register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
            *cred_id.borrow_mut() = id;
            before.set(u128::from_le_bytes(
                crate::credential::cred_store_state(&mut fs).unwrap(),
            ));
            (fs, medium)
        },
        |fs| {
            let mut state = armed(PERM_CM);
            let mut out = [0u8; 512];
            let req = cm_request(
                0x07,
                Some(&subpara_update(
                    &cred_id.borrow(),
                    &[1, 1],
                    "alice2",
                    "Alice Two",
                )),
                &TOKEN,
            );
            run(fs, &mut state, &req, &mut out).is_ok()
        },
        |fs| {
            let _ = crate::credmgmt::settle_rp_records(fs);
        },
        |fs, budget, _second, completed, medium| {
            let mut state = armed(PERM_CM);
            let mut out = [0u8; 512];
            let rp_hash = sha256(b"example.com");
            let n = run(
                fs,
                &mut state,
                &cm_request(0x04, Some(&subpara_rpidhash(&rp_hash)), &TOKEN),
                &mut out,
            )
            .unwrap_or_else(|e| {
                panic!("budget {budget}: the credential no longer enumerates: {e:?}")
            });
            let name = cred_user_name(&out[..n]);
            assert!(
                name == "alice" || name == "alice2",
                "budget {budget}: neither the old name nor the new one ({name}) — {:?}",
                medium.ops()
            );
            let now = u128::from_le_bytes(crate::credential::cred_store_state(fs).unwrap());
            if name == "alice2" {
                assert_ne!(
                    now,
                    before.get(),
                    "budget {budget}: the rewrite landed behind an unchanged store state — {:?}",
                    medium.ops()
                );
            }
            if completed {
                assert_eq!(
                    name, "alice2",
                    "budget {budget}: the update reported success"
                );
            }
        },
    ));
}

/// Every live `EF_CRED` slot, in order.
fn cred_slots<S: Storage>(fs: &mut Fs<S>) -> std::vec::Vec<u16> {
    (0..MAX_RESIDENT_CREDENTIALS)
        .filter(|&i| fs.has_data(EF_CRED + i))
        .collect()
}

/// The stored count of every `EF_RP` record, in slot order.
fn rp_counts<S: Storage>(fs: &mut Fs<S>) -> std::vec::Vec<u8> {
    let mut buf = [0u8; RP_REC_MAX];
    (0..MAX_RESIDENT_CREDENTIALS)
        .filter_map(|j| fs.read(EF_RP + j, &mut buf).map(|_| buf[0]))
        .collect()
}

/// A delete torn after the credential went and before its RP record did leaves an
/// RP that `enumerateRPs` lists and whose `enumerateCredentialsBegin` answers
/// NO_CREDENTIALS — until the boot pass settles it, which a power cut always reaches.
#[test]
fn the_rp_a_torn_last_delete_leaves_behind_is_settled_at_boot() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1], "alice");
    let slot = cred_slots(&mut fs)[0];
    fs.delete(EF_CRED + slot).unwrap(); // the cut, after the credential went
    let mut out = [0u8; 512];
    let rps = cm_request(0x02, None, &TOKEN);
    assert!(
        run(&mut fs, &mut armed(PERM_CM), &rps, &mut out).is_ok(),
        "precondition: the torn delete left an RP to list"
    );
    let rp_hash = sha256(b"example.com");
    let creds = cm_request(0x04, Some(&subpara_rpidhash(&rp_hash)), &TOKEN);
    assert_eq!(
        run(&mut fs, &mut armed(PERM_CM), &creds, &mut out),
        Err(CtapError::NoCredentials),
        "precondition: and nothing under it"
    );

    settle_rp_records(&mut fs).unwrap();
    assert_eq!(rp_counts(&mut fs), std::vec::Vec::<u8>::new());
    assert_eq!(
        run(&mut fs, &mut armed(PERM_CM), &rps, &mut out),
        Err(CtapError::NoCredentials),
        "the settled store still lists an RP with no credential"
    );
}

#[test]
fn settling_brings_a_count_left_high_back_to_the_credentials() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1], "alice");
    register(&mut fs, &mut rng, "example.com", &[2], "bob");
    register(&mut fs, &mut rng, "other.example", &[3], "carol");
    assert_eq!(rp_counts(&mut fs), [2, 1]);
    let slot = cred_slots(&mut fs)[0];
    fs.delete(EF_CRED + slot).unwrap();
    settle_rp_records(&mut fs).unwrap();
    assert_eq!(rp_counts(&mut fs), [1, 1]);
}

#[test]
fn settling_a_consistent_store_writes_nothing() {
    let (mut fs, mut rng) = setup();
    register(&mut fs, &mut rng, "example.com", &[1], "alice");
    register(&mut fs, &mut rng, "other.example", &[2], "bob");
    let before = fs.write_gen();
    settle_rp_records(&mut fs).unwrap();
    assert_eq!(
        fs.write_gen(),
        before,
        "a boot pass wrote over a store it had nothing to settle"
    );
}

/// A credential the medium cannot read may be the one an RP still names, so the
/// pass refuses outright rather than count it out and delete a live RP's record.
#[test]
fn a_credential_that_cannot_be_read_settles_nothing() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    crate::tests::uv_optional(&mut fs);
    fs.scan();
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    register(&mut fs, &mut rng, "example.com", &[1], "alice");
    let slot = cred_slots(&mut fs)[0];
    medium.stick(Some(EF_CRED + slot));
    assert!(settle_rp_records(&mut fs).is_err());
    medium.stick(None);
    assert_eq!(
        rp_counts(&mut fs),
        [1],
        "an unreadable credential's RP was settled away"
    );
}

// The read-fault sweep lives in its own file; it needs this module's fixtures.
#[path = "credmgmt_reads_tests.rs"]
mod reads;

// The compound sweep (a cut during the recovery of a cut) has its own file; it
// needs this module's fixtures.
#[path = "credmgmt_recovery_tests.rs"]
mod recovery;

#[path = "credmgmt_mutation_tests.rs"]
mod mutation;

/// deleteCredential and updateUserInformation name a credential by its id, and a
/// record the flash would not serve may hold it: `NO_CREDENTIALS` there tells a
/// platform to forget a passkey that is still stored, so the lookup fails instead.
#[test]
fn a_lookup_over_an_unread_record_fails_rather_than_deny_the_passkey() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    crate::tests::uv_optional(&mut fs);
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    let (alice, ..) = register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    let (bob, ..) = register(&mut fs, &mut rng, "example.com", &[2, 2], "bob");
    let [alice_slot, bob_slot] = cred_slots(&mut fs)[..] else {
        panic!("two passkeys, two slots");
    };
    let mut out = [0u8; 256];
    let update = |id: &[u8], uid: &[u8]| {
        cm_request(
            0x07,
            Some(&subpara_update(id, uid, "renamed", "Renamed")),
            &TOKEN,
        )
    };

    medium.stick(Some(EF_CRED + alice_slot));
    for req in [
        cm_request(0x06, Some(&subpara_cred(&alice)), &TOKEN),
        update(&alice, &[1, 1]),
    ] {
        assert_eq!(
            run(&mut fs, &mut armed(PERM_CM), &req, &mut out),
            Err(CtapError::Other),
            "a passkey the flash would not serve was denied"
        );
    }
    // Found past the unread record, bob is served; and read once more by the
    // update itself, a fault there fails it the same way.
    medium.stick_after(EF_CRED + bob_slot, 1);
    assert_eq!(
        run(
            &mut fs,
            &mut armed(PERM_CM),
            &update(&bob, &[2, 2]),
            &mut out
        ),
        Err(CtapError::Other)
    );
    medium.stick(Some(EF_CRED + alice_slot));
    let delete_bob = cm_request(0x06, Some(&subpara_cred(&bob)), &TOKEN);
    assert_eq!(
        run(&mut fs, &mut armed(PERM_CM), &delete_bob, &mut out),
        Ok(0)
    );
    medium.stick(None);
    assert_eq!(cred_slots(&mut fs), [alice_slot], "alice is still stored");
}

/// A record the flash would not serve fails only the credential lists it could
/// belong to: example.com's EF_RP count says its walk found every one of its
/// passkeys, so other.com's unread record cannot be among them.
#[test]
fn an_unread_passkey_fails_only_the_lists_it_could_be_in() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    crate::tests::uv_optional(&mut fs);
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    register(&mut fs, &mut rng, "other.com", &[3, 3], "carol");
    register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    register(&mut fs, &mut rng, "example.com", &[2, 2], "bob");
    let [carol_slot, alice_slot, _] = cred_slots(&mut fs)[..] else {
        panic!("three passkeys, three slots");
    };
    let begin = |fs: &mut Fs<_>, rp: &[u8]| {
        let mut out = [0u8; 512];
        let req = cm_request(0x04, Some(&subpara_rpidhash(&sha256(rp))), &TOKEN);
        run(fs, &mut armed(PERM_CM), &req, &mut out).map(|n| parse_cred(&out[..n], true).3)
    };

    medium.stick(Some(EF_CRED + carol_slot));
    assert_eq!(begin(&mut fs, b"example.com"), Ok(Some(2)));
    assert_eq!(begin(&mut fs, b"other.com"), Err(CtapError::Other));
    medium.stick(Some(EF_CRED + alice_slot));
    assert_eq!(begin(&mut fs, b"example.com"), Err(CtapError::Other));
    medium.stick(None);
    assert_eq!(begin(&mut fs, b"other.com"), Ok(Some(1)));
}

/// getNext walks the index its Begin built: a record the Begin counted and the
/// flash then would not serve fails the leg, where a rebuild under the walk cached
/// it as prefix 0 and answered the passkey after it, or none, in its place.
#[test]
fn a_get_next_over_a_counted_passkey_it_could_not_read_fails_the_leg() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    crate::tests::uv_optional(&mut fs);
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    register(&mut fs, &mut rng, "other.com", &[3, 3], "carol");
    register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    register(&mut fs, &mut rng, "example.com", &[2, 2], "bob");
    register(&mut fs, &mut rng, "example.com", &[4, 4], "dave");
    let [carol_slot, _, bob_slot, _] = cred_slots(&mut fs)[..] else {
        panic!("four passkeys, four slots");
    };
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 512];
    medium.stick(Some(EF_CRED + carol_slot));
    let req = cm_request(
        0x04,
        Some(&subpara_rpidhash(&sha256(b"example.com"))),
        &TOKEN,
    );
    let n = run(&mut fs, &mut state, &req, &mut out).unwrap();
    assert_eq!(parse_cred(&out[..n], true).3, Some(3));
    medium.stick_once(EF_CRED + bob_slot);
    assert_eq!(
        run(&mut fs, &mut state, &cm_next(0x05), &mut out),
        Err(CtapError::Other)
    );
    let mut names = std::vec::Vec::new();
    for _ in 0..2 {
        let n = run(&mut fs, &mut state, &cm_next(0x05), &mut out).unwrap();
        names.push(cred_user_name(&out[..n]));
    }
    assert_eq!(names, ["bob", "dave"], "the retried leg lost its place");
}

/// A write under a credential walk rebuilds the index, and the rebuild cannot use
/// the Begin's count check: an unread record there ends the walk, and the next
/// getNext answers as after any ended walk.
#[test]
fn an_unread_record_in_a_rebuild_under_the_walk_ends_it() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    crate::tests::uv_optional(&mut fs);
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    register(&mut fs, &mut rng, "other.com", &[3, 3], "carol");
    register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    register(&mut fs, &mut rng, "example.com", &[2, 2], "bob");
    let carol_slot = cred_slots(&mut fs)[0];
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 512];
    let req = cm_request(
        0x04,
        Some(&subpara_rpidhash(&sha256(b"example.com"))),
        &TOKEN,
    );
    run(&mut fs, &mut state, &req, &mut out).unwrap();
    // Any write moves `write_gen`; one another command makes does too.
    fs.put(
        crate::consts::EF_LARGEBLOB,
        &crate::consts::LARGEBLOB_INITIAL,
    )
    .unwrap();
    medium.stick(Some(EF_CRED + carol_slot));
    assert_eq!(
        run(&mut fs, &mut state, &cm_next(0x05), &mut out),
        Err(CtapError::Other)
    );
    medium.stick(None);
    assert_eq!(
        run(&mut fs, &mut state, &cm_next(0x05), &mut out),
        Err(CtapError::NotAllowed)
    );
}

/// A token scoped to example.com, deleting by id: another RP's stored passkey and
/// an id stored nowhere answer alike with a record unread, as they do without one.
#[test]
fn a_scoped_token_learns_nothing_from_a_lookup_the_flash_failed() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    crate::tests::uv_optional(&mut fs);
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    let (carol, ..) = register(&mut fs, &mut rng, "other.com", &[3, 3], "carol");
    register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    register(&mut fs, &mut rng, "third.com", &[4, 4], "dave");
    let dave_slot = cred_slots(&mut fs)[2];
    let scoped = || {
        let mut s = armed(PERM_CM);
        s.paut.has_rp_id = true;
        s.paut.rp_id_hash = sha256(b"example.com");
        s
    };
    let mut out = [0u8; 256];
    for (id, rename) in [
        (&carol[..], false),
        (&[0x55; 42][..], false),
        (&carol[..], true),
    ] {
        let req = if rename {
            cm_request(0x07, Some(&subpara_update(id, &[3, 3], "x", "X")), &TOKEN)
        } else {
            cm_request(0x06, Some(&subpara_cred(id)), &TOKEN)
        };
        medium.stick(None);
        let healthy = run(&mut fs, &mut scoped(), &req, &mut out);
        medium.stick(Some(EF_CRED + dave_slot));
        let faulted = run(&mut fs, &mut scoped(), &req, &mut out);
        assert_eq!(healthy, Err(CtapError::PinAuthInvalid));
        assert_eq!(faulted, healthy, "{id:02X?}: the answer told a fault apart");
    }
}

/// A RAM medium that fails one chosen read of each planned fid: `(fid, skip)` lets
/// `skip` reads of `fid` through and fails the next.
struct FaultPlan {
    inner: cfbk_fs::storage::ram::RamStorage,
    plan: std::rc::Rc<std::cell::RefCell<std::vec::Vec<(u16, u32)>>>,
    err: bool,
}

impl Storage for FaultPlan {
    fn read(&mut self, fid: u16, buf: &mut [u8]) -> Option<usize> {
        let mut plan = self.plan.borrow_mut();
        self.err = false;
        if let Some(i) = plan.iter().position(|&(f, _)| f == fid) {
            if plan[i].1 == 0 {
                plan.remove(i);
                self.err = true;
                return None;
            }
            plan[i].1 -= 1;
        }
        self.inner.read(fid, buf)
    }
    fn write(&mut self, fid: u16, data: &[u8]) -> cfbk_sdk::error::Result<()> {
        self.inner.write(fid, data)
    }
    fn remove(&mut self, fid: u16) -> cfbk_sdk::error::Result<()> {
        self.inner.remove(fid)
    }
    fn size(&mut self, fid: u16) -> Option<usize> {
        self.err = false;
        self.inner.size(fid)
    }
    fn for_each_key(&mut self, f: &mut dyn FnMut(u16)) -> bool {
        self.inner.for_each_key(f)
    }
    fn last_error(&self) -> bool {
        self.err
    }
}

/// Two faults in one getNext: a rebuild under the walk that could not read one
/// counted passkey, and a read of the walk itself that failed after it. The walk
/// ends before the second can answer; it once left the index behind as current,
/// and the legs after skipped the passkey the rebuild could not read.
#[test]
fn a_rebuild_that_missed_a_counted_passkey_ends_the_walk_before_it_reads() {
    let plan = std::rc::Rc::new(std::cell::RefCell::new(std::vec::Vec::new()));
    let mut fs = Fs::new(FaultPlan {
        inner: cfbk_fs::storage::ram::RamStorage::new(),
        plan: plan.clone(),
        err: false,
    });
    fs.scan();
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    for (uid, name) in [(1u8, "alice"), (2, "bob"), (3, "dave"), (4, "erin")] {
        register(&mut fs, &mut rng, "example.com", &[uid, uid], name);
    }
    let [_, bob_slot, dave_slot, _] = cred_slots(&mut fs)[..] else {
        panic!("four passkeys, four slots");
    };
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 512];
    let req = cm_request(
        0x04,
        Some(&subpara_rpidhash(&sha256(b"example.com"))),
        &TOKEN,
    );
    let n = run(&mut fs, &mut state, &req, &mut out).unwrap();
    assert_eq!(parse_cred(&out[..n], true).3, Some(4));
    fs.put(
        crate::consts::EF_LARGEBLOB,
        &crate::consts::LARGEBLOB_INITIAL,
    )
    .unwrap();
    plan.borrow_mut()
        .extend([(EF_CRED + dave_slot, 0), (EF_CRED + bob_slot, 1)]);
    let legs: std::vec::Vec<_> = (0..4)
        .map(|_| run(&mut fs, &mut state, &cm_next(0x05), &mut out).map(|_| ()))
        .collect();
    assert_eq!(
        legs,
        [
            Err(CtapError::Other),
            Err(CtapError::NotAllowed),
            Err(CtapError::NotAllowed),
            Err(CtapError::NotAllowed),
        ]
    );
}

/// `decrement_rp` refuses only when the RP it must decrement could be the record
/// the flash would not serve: an unreadable record of another RP does not stop a
/// delete from settling its own RP's count.
#[test]
fn a_delete_settles_its_rp_past_another_rps_unread_record() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    crate::tests::uv_optional(&mut fs);
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    register(&mut fs, &mut rng, "other.com", &[3, 3], "carol");
    let (alice, ..) = register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    register(&mut fs, &mut rng, "example.com", &[2, 2], "bob");
    assert_eq!(
        rp_counts(&mut fs),
        [1, 2],
        "control: other.com, then example.com"
    );

    medium.stick(Some(EF_RP)); // other.com's record
    let mut out = [0u8; 256];
    let req = cm_request(0x06, Some(&subpara_cred(&alice)), &TOKEN);
    let deleted = run(&mut fs, &mut armed(PERM_CM), &req, &mut out);
    medium.stick(None);
    assert_eq!(
        deleted,
        Ok(0),
        "another RP's unread record cannot be example.com's"
    );
    assert_eq!(
        rp_counts(&mut fs),
        [1, 1],
        "and example.com's count went down"
    );
}

/// Two credMgmt changes in a row each give the store tag (encCredStoreState) a value of
/// its own: a second tag equal to the first would tell a platform that cached after the
/// first change that nothing changed since.
#[test]
fn two_changes_in_a_row_leave_two_different_store_tags() {
    use crate::credential::cred_store_state;

    let (mut fs, mut rng) = setup();
    let (alice, ..) = register(&mut fs, &mut rng, "example.com", &[1, 1], "alice");
    let (bob, ..) = register(&mut fs, &mut rng, "example.com", &[2, 2], "bob");
    let mut state = armed(PERM_CM);
    let mut out = [0u8; 256];
    let mut tags = std::vec![cred_store_state(&mut fs).unwrap()];
    for id in [&alice, &bob] {
        let req = cm_request(0x06, Some(&subpara_cred(id)), &TOKEN);
        run(&mut fs, &mut state, &req, &mut out).unwrap();
        tags.push(cred_store_state(&mut fs).unwrap());
    }
    assert!(
        tags[1] != tags[0] && tags[2] != tags[1] && tags[2] != tags[0],
        "the tag before, after one delete, after two: {tags:02x?}"
    );
}

/// The RNG a credMgmt command runs with here, seeded by the store's write generation. A
/// replay from the same start state draws what it drew, which `probe::sweep` holds a
/// faulted run to, and a command after a change to the store draws afresh.
fn command_rng<S: Storage>(fs: &Fs<S>) -> SeqRng {
    SeqRng(7 + u64::from(fs.write_gen()))
}

#[path = "credmgmt_decisions_tests.rs"]
mod decisions;

#[path = "credential_restart_tests.rs"]
mod credential_restarts;

#[test]
fn incomplete_slot_inventory_probes_absent_records_without_inventing_owners() {
    let mut fs = Fs::new(cfbk_fs::storage::faults::TruncatedWalk::new());
    fs.scan();
    let generation = fs.write_gen();
    assert_eq!(find_resident(&mut fs, &[0x55; CRED_RESIDENT_LEN]), Ok(None));
    assert_eq!(decrement_rp(&mut fs, &[0x66; 32]), Ok(()));
    assert_eq!(fs.write_gen(), generation);
}

#[cfg(feature = "largeblob-ext")]
#[test]
fn legacy_large_blob_key_credentials_do_not_expose_the_retired_field() {
    use crate::credential::{CredExt, credential_store};
    let (mut fs, mut rng) = setup();
    let rp_hash = sha256(b"example.com");
    let seed = crate::seed::load_keydev(&dev(), &mut fs).unwrap();
    let input = CredInput {
        rp_id: "example.com",
        user_id: b"legacy",
        user_name: "alice",
        user_display_name: "Alice",
        use_sign_count: true,
        rk: true,
        created_ms: 1,
        alg: ALG_ES256,
        curve: i64::from(crate::consts::CURVE_P256),
        ext: CredExt {
            large_blob_key: true,
            ..CredExt::default()
        },
    };
    let mut boxed = [0; CRED_BOX_MAX];
    let n = credential_create(
        seed.expose(),
        &dev(),
        &input,
        &rp_hash,
        &[0x55; crate::credential::IV_LEN],
        &mut boxed,
    )
    .unwrap();
    let mut scratch = [0; CRED_REC_MAX];
    assert!(
        credential_load(seed.expose(), &boxed[..n], &rp_hash, &mut scratch)
            .unwrap()
            .ext
            .large_blob_key
    );
    credential_store(
        seed.expose(),
        &dev(),
        &mut fs,
        &mut rng,
        &boxed[..n],
        &rp_hash,
        input.rp_id,
        input.user_id,
        &[],
    )
    .unwrap();
    let mut state = armed(PERM_CM);
    let mut response = [0; 1024];
    let n = run(
        &mut fs,
        &mut state,
        &cm_request(0x04, Some(&subpara_rpidhash(&rp_hash)), &TOKEN),
        &mut response,
    )
    .unwrap();
    let mut decoder = Decoder::new(&response[..n]);
    for _ in 0..decoder.map().unwrap().unwrap() {
        assert_ne!(decoder.u8().unwrap(), 0x0B);
        decoder.skip().unwrap();
    }
    assert_eq!(decoder.position(), n);
}

#[test]
fn enumerate_credentials_refuses_a_present_but_short_rp_hash_without_writing() {
    let (mut fs, _) = setup();
    let mut state = armed(PERM_CM);
    let mut parameters = vec![0xa1, 1, 0x58, 31];
    parameters.extend([0xa5; 31]);
    let request = cm_request(0x04, Some(&parameters), &TOKEN);
    let generation = fs.write_gen();
    let mut output = [0xa5; 256];
    assert_eq!(
        run(&mut fs, &mut state, &request, &mut output),
        Err(CtapError::MissingParameter)
    );
    assert_eq!(fs.write_gen(), generation);
    assert_eq!(output, [0xa5; 256]);
}

#[cfg(feature = "composite-pqc")]
#[test]
fn composite_enumeration_preserves_the_registered_key_after_update() {
    for suite in crate::composite::SUITES {
        let (mut fs, mut rng) = setup();
        crate::tests::uv_optional(&mut fs);
        let mut out = [0u8; crate::consts::MAX_MSG_SIZE as usize];
        let mut ctx = Ctx {
            presence: &mut crate::AlwaysConfirm,
            dev: dev(),
            fs: &mut fs,
            rng: &mut rng,
            state: &mut FidoState::new(),
            now_ms: 10,
        };
        let req = mc_request_alg("example.com", b"a", "alice", suite.alg);
        let n = make_credential(&mut ctx, &req, &mut out).unwrap();
        let mut d = Decoder::new(&out[..n]);
        d.map().unwrap();
        assert_eq!(d.u8().unwrap(), 1);
        d.skip().unwrap();
        assert_eq!(d.u8().unwrap(), 2);
        let ad = d.bytes().unwrap();
        let end = 55 + usize::from(u16::from_be_bytes([ad[53], ad[54]]));
        let update = subpara_update(&ad[55..end], b"a", "alice2", "Alice Two");
        let key = ad[end..].to_vec();
        let mut state = armed(PERM_CM);
        run(
            &mut fs,
            &mut state,
            &cm_request(0x07, Some(&update), &TOKEN),
            &mut out,
        )
        .unwrap();
        let rp = subpara_rpidhash(&sha256(b"example.com"));
        let n = run(
            &mut fs,
            &mut state,
            &cm_request(0x04, Some(&rp), &TOKEN),
            &mut out,
        )
        .unwrap();
        assert!(out[..n].windows(key.len()).any(|w| w == key));
    }
}
