// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

const HASH: [u8; 32] = [0x5C; 32];
const PLATFORM: [u8; 32] = [3; 32];
const DEVICE: [u8; 32] = [4; 32];
const TOKEN: [u8; TOKEN_LEN] = [0xA7; TOKEN_LEN];

type Encoded = Result<(), minicbor::encode::Error<std::convert::Infallible>>;

/// A reply body behind a status of success.
fn ok(f: impl FnOnce(&mut Encoder<Vec<u8>>) -> Encoded) -> Vec<u8> {
    encode(0, f).unwrap()
}

struct Options {
    uv: Option<bool>,
    pin: bool,
    always_uv: bool,
    uv_not_required: bool,
    list: u64,
}

const NO_PIN: Options = Options {
    uv: Some(false),
    pin: false,
    always_uv: false,
    uv_not_required: true,
    list: 2,
};
const WITH_PIN: Options = Options {
    uv: Some(true),
    pin: true,
    ..NO_PIN
};

fn get_info(o: &Options) -> Vec<u8> {
    ok(|e| {
        e.map(5)?.u8(1)?.array(1)?.str("FIDO_2_1")?;
        e.u8(4)?.map(3 + u64::from(o.uv.is_some()))?;
        if let Some(uv) = o.uv {
            e.str("uv")?.bool(uv)?;
        }
        e.str("alwaysUv")?.bool(o.always_uv)?;
        e.str("clientPin")?.bool(o.pin)?;
        e.str("makeCredUvNotRqd")?.bool(o.uv_not_required)?;
        e.u8(5)?.u64(400)?.u8(7)?.u64(o.list)?.u8(8)?.u64(40)?;
        Ok(())
    })
}

fn create(discoverable: bool, verify: Verify) -> Request {
    Request {
        kind: Kind::Create {
            rp_name: "Demo".into(),
            user: User {
                id: vec![9; 16],
                name: "alice".into(),
                display_name: "Alice".into(),
            },
            algorithms: vec![-7, -8],
            discoverable,
        },
        rp_id: "localhost".into(),
        client_data_hash: HASH,
        credentials: Vec::new(),
        verify,
        ext: Extensions::default(),
    }
}

fn get(credentials: Vec<Vec<u8>>, verify: Verify) -> Request {
    Request {
        kind: Kind::Get,
        credentials,
        ..create(false, verify)
    }
}

fn sent(step: Result<Step, Failure>) -> Vec<u8> {
    match step {
        Ok(Step::Send(m)) => m,
        other => panic!("not a request: {other:?}"),
    }
}

fn begin(r: Request, o: &Options) -> (Ceremony, Result<Step, Failure>) {
    let (mut c, first) = Ceremony::begin(r, PLATFORM);
    assert_eq!(first, [CTAP_GET_INFO]);
    let step = c.reply(&get_info(o));
    (c, step)
}

/// Whether the ceremony's first step after getInfo is a verification.
fn verifies(r: Request, o: &Options) -> bool {
    sent(begin(r, o).1)[0] == CTAP_CLIENT_PIN
}

fn value(message: &[u8], key: u32) -> Option<Vec<u8>> {
    let mut found = None;
    let mut d = Decoder::new(&message[1..]);
    members(
        &mut d,
        |d| d.u32(),
        |k, v| {
            if k == key {
                let from = v.position();
                v.skip()?;
                found = Some(v.input()[from..v.position()].to_vec());
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(d.position(), message.len() - 1, "bytes after the map");
    found
}

fn ids(message: &[u8], key: u32) -> Vec<Vec<u8>> {
    let list = value(message, key).unwrap_or(vec![0x80]);
    let mut d = Decoder::new(&list);
    let n = d.array().unwrap().unwrap();
    (0..n)
        .map(|_| {
            let mut id = Vec::new();
            members(
                &mut d,
                |d| d.str(),
                |k, v| {
                    if k == "id" {
                        id = v.bytes()?.to_vec();
                    }
                    Ok(())
                },
            )
            .unwrap();
            id
        })
        .collect()
}

fn signed(id: &[u8], count: Option<u64>) -> Vec<u8> {
    ok(|e| {
        e.map(3 + u64::from(count.is_some()))?.u8(1)?.map(2)?;
        e.str("id")?.bytes(id)?.str("type")?.str("public-key")?;
        e.u8(2)?.bytes(&[1; 37])?.u8(3)?.bytes(&[2; 70])?;
        if let Some(n) = count {
            e.u8(5)?.u64(n)?;
        }
        Ok(())
    })
}

/// Take the ceremony through verification and return the request that follows.
fn verified(r: Request) -> (Vec<u8>, Vec<u8>, Ceremony) {
    let (mut c, step) = begin(r, &WITH_PIN);
    let agreement = sent(step);
    assert_eq!(value(&agreement, 2).unwrap(), [GET_KEY_AGREEMENT]);
    let (x, y) = pinproto::public_xy(&DEVICE).unwrap();
    let ask = sent(c.reply(&ok(|e| {
        e.map(1)?.u8(1)?.map(5)?.u8(1)?.u8(2)?.u8(3)?.i8(-25)?;
        e.i8(-1)?.u8(1)?.i8(-2)?.bytes(&x)?.i8(-3)?.bytes(&y)?;
        Ok(())
    })));
    let (px, py) = pinproto::public_xy(&PLATFORM).unwrap();
    let mut shared = [0; 64];
    pinproto::ecdh(PROTO, &DEVICE, &px, &py, &mut shared).unwrap();
    let mut blob = [0; 48];
    let n = pinproto::encrypt(PROTO, &shared, &[7; 16], &TOKEN, &mut blob).unwrap();
    let request = sent(c.reply(&ok(|e| {
        e.map(1)?.u8(2)?.bytes(&blob[..n])?;
        Ok(())
    })));
    (ask, request, c)
}

#[test]
fn verification_follows_the_request_and_what_the_key_can_do() {
    use Verify::*;
    let always = Options {
        always_uv: true,
        ..WITH_PIN
    };
    for (request, options, expected) in [
        (create(false, Discouraged), &WITH_PIN, false),
        // CTAP 2.1 §6.1.2: a discoverable credential needs the PIN once one is set.
        (create(true, Discouraged), &WITH_PIN, true),
        (create(false, Preferred), &WITH_PIN, true),
        (create(true, Preferred), &NO_PIN, false),
        (create(false, Required), &WITH_PIN, true),
        (create(false, Discouraged), &always, true),
        (get(vec![], Discouraged), &WITH_PIN, false),
        (get(vec![], Preferred), &WITH_PIN, true),
        (get(vec![], Preferred), &NO_PIN, false),
        (get(vec![], Discouraged), &always, true),
    ] {
        assert_eq!(verifies(request, options), expected);
    }
    let strict = Options {
        uv_not_required: false,
        ..WITH_PIN
    };
    assert!(verifies(create(false, Discouraged), &strict));
}

#[test]
fn a_key_that_cannot_verify_refuses_only_what_requires_it() {
    let no_pad = Options {
        uv: None,
        pin: true,
        ..NO_PIN
    };
    for (request, options) in [
        (create(true, Verify::Required), &NO_PIN),
        (get(vec![], Verify::Required), &NO_PIN),
        (create(true, Verify::Discouraged), &no_pad),
    ] {
        assert_eq!(begin(request, options).1, Err(Failure::NoVerification));
    }
}

#[test]
fn the_token_is_scoped_and_signs_the_client_data_hash() {
    let mut tag = [0; 32];
    pinproto::authenticate(PROTO, &TOKEN, &HASH, &mut tag).unwrap();
    let mut proof = vec![0x58, 32];
    proof.extend(tag);

    let (ask, request, _) = verified(create(true, Verify::Required));
    assert_eq!(value(&ask, 2).unwrap(), [GET_TOKEN_USING_UV]);
    assert_eq!(value(&ask, 9).unwrap(), [PERM_MC | PERM_GA]);
    assert_eq!(value(&ask, 10).unwrap(), b"\x69localhost");
    assert_eq!(request[0], CTAP_MAKE_CREDENTIAL);
    assert_eq!(value(&request, 8).unwrap(), proof);
    assert_eq!(value(&request, 9).unwrap(), [PROTO_ID]);

    let (ask, request, _) = verified(get(vec![], Verify::Required));
    assert_eq!(value(&ask, 9).unwrap(), [PERM_GA]);
    assert_eq!(request[0], CTAP_GET_ASSERTION);
    assert_eq!(value(&request, 6).unwrap(), proof);
    assert_eq!(value(&request, 7).unwrap(), [PROTO_ID]);
}

#[test]
fn a_create_carries_the_page_s_choices() {
    let mut r = create(true, Verify::Discouraged);
    r.credentials = vec![vec![1; 8], vec![2; 8]];
    let m = sent(begin(r, &NO_PIN).1);
    assert_eq!(m[0], CTAP_MAKE_CREDENTIAL);
    assert_eq!(value(&m, 1).unwrap()[2..], HASH);
    assert_eq!(
        value(&m, 2).unwrap(),
        b"\xa2\x62id\x69localhost\x64name\x64Demo"
    );
    assert_eq!(value(&m, 4).unwrap()[..7], *b"\x82\xa2\x63alg\x26");
    assert_eq!(ids(&m, 5), [vec![1; 8], vec![2; 8]]);
    assert_eq!(value(&m, 7).unwrap(), b"\xa1\x62rk\xf5");
    assert_eq!(value(&m, 8), None);
}

#[test]
fn a_long_list_is_probed_silently_before_the_person_is_asked() {
    let list: Vec<Vec<u8>> = (0..5).map(|i| vec![i; 8]).collect();
    let (mut c, step) = begin(get(list.clone(), Verify::Discouraged), &NO_PIN);
    let first = sent(step);
    assert_eq!(ids(&first, 3), list[..2]);
    assert_eq!(value(&first, 5).unwrap(), b"\xa1\x62up\xf4");
    let second = sent(c.reply(&[NO_CREDENTIALS]));
    assert_eq!(ids(&second, 3), list[2..4]);
    let real = sent(c.reply(&signed(&list[3], None)));
    assert_eq!(ids(&real, 3), list[3..4]);
    assert_eq!(value(&real, 5).unwrap(), b"\xa1\x62up\xf5");

    // Nothing here: the last request still has a list, never a search for any key.
    let (mut c, _) = begin(get(list.clone(), Verify::Discouraged), &NO_PIN);
    sent(c.reply(&[NO_CREDENTIALS]));
    assert_eq!(ids(&sent(c.reply(&[NO_CREDENTIALS])), 3), list[4..]);
    let real = sent(c.reply(&[NO_CREDENTIALS]));
    assert_eq!(ids(&real, 3).len(), 2);
    assert_eq!(value(&real, 5).unwrap(), b"\xa1\x62up\xf5");

    let (mut c, _) = begin(get(list, Verify::Discouraged), &NO_PIN);
    assert_eq!(c.reply(&[0x36]), Err(Failure::Status(0x36)));
}

#[test]
fn a_foreign_long_id_is_dropped_without_widening_the_search() {
    let r = get(vec![vec![1; 41], vec![2; 40]], Verify::Discouraged);
    assert_eq!(ids(&sent(begin(r, &NO_PIN).1), 3), [vec![2; 40]]);
    let r = get(vec![vec![1; 41]], Verify::Discouraged);
    assert_eq!(begin(r, &NO_PIN).1, Err(Failure::Status(NO_CREDENTIALS)));
}

#[test]
fn every_assertion_the_key_holds_is_collected() {
    let (mut c, _) = begin(get(vec![], Verify::Discouraged), &NO_PIN);
    for _ in 0..2 {
        let next = sent(c.reply(&signed(&[1; 8], Some(3))));
        assert_eq!(next, [CTAP_GET_NEXT_ASSERTION]);
    }
    let Ok(Step::Done(Answer::Assertions(all))) = c.reply(&signed(&[1; 8], None)) else {
        panic!("not finished");
    };
    assert_eq!(all.len(), 3);
}

#[test]
fn a_reply_that_leaves_out_the_only_credential_still_names_it() {
    let (mut c, _) = begin(get(vec![vec![6; 8]], Verify::Discouraged), &NO_PIN);
    let reply = ok(|e| {
        e.map(2)?.u8(2)?.bytes(&[1; 37])?.u8(3)?.bytes(&[2; 70])?;
        Ok(())
    });
    let Ok(Step::Done(Answer::Assertions(all))) = c.reply(&reply) else {
        panic!("not finished");
    };
    assert_eq!(all[0].credential, [6; 8]);
}

#[test]
fn replies_outside_the_protocol_are_errors_not_panics() {
    let good = signed(&[1; 8], None);
    for reply in [&[][..], &[0], &[0, 0xBF], &[0, 0xA1, 1], &[0, 0x80]] {
        let (mut c, _) = begin(get(vec![], Verify::Discouraged), &NO_PIN);
        assert!(matches!(c.reply(reply), Err(Failure::Malformed(_))));
    }
    for end in 1..good.len() {
        let (mut c, _) = begin(get(vec![], Verify::Discouraged), &NO_PIN);
        assert!(c.reply(&good[..end]).is_err(), "cut at {end}");
    }
    let mut r = create(false, Verify::Discouraged);
    r.rp_id = "x".repeat(400);
    assert_eq!(begin(r, &NO_PIN).1, Err(Failure::TooLarge));
}

fn made(cose: &[u8]) -> Created {
    let mut auth_data = vec![0; 53];
    auth_data.extend([0, 4, 0xC, 0xD, 0xE, 0xF]);
    auth_data.extend(cose);
    let body = ok(|e| {
        e.map(3)?.u8(1)?.str("packed")?.u8(2)?.bytes(&auth_data)?;
        e.u8(3)?.map(1)?.str("alg")?.i8(-7)?;
        Ok(())
    });
    created(&body[1..]).unwrap()
}

#[test]
fn a_new_credential_yields_its_id_key_and_attestation_object() {
    let (x, y) = pinproto::public_xy(&DEVICE).unwrap();
    let cose = ok(|e| {
        e.map(5)?.u8(1)?.u8(2)?.u8(3)?.i8(-7)?.i8(-1)?.u8(1)?;
        e.i8(-2)?.bytes(&x)?.i8(-3)?.bytes(&y)?;
        Ok(())
    });
    let c = made(&cose[1..]);
    let credential = c.credential().unwrap();
    assert_eq!(credential.id, [0xC, 0xD, 0xE, 0xF]);
    assert_eq!(credential.algorithm, -7);
    let spki = credential.spki.unwrap();
    assert_eq!((spki.len(), spki[1]), (91, 89));
    assert_eq!(spki[27..], [x, y].concat());

    let full = c.attestation_object(true);
    assert!(full.starts_with(b"\xa3\x63fmt\x66packed\x67attStmt\xa1\x63alg\x26\x68authData"));
    assert!(full.ends_with(&c.auth_data));
    let bare = c.attestation_object(false);
    assert!(bare.starts_with(b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData"));
}

#[test]
fn every_public_key_prefix_states_the_length_that_follows() {
    for (x, y, algorithm) in [(32, None, "ed25519"), (32, Some(32), "p256")]
        .into_iter()
        .chain([(48, Some(48), "p384"), (66, Some(66), "p521")])
    {
        let der = spki(&vec![1; x], y.map(|n| vec![2; n]).as_deref()).unwrap();
        let (length, header) = match der[1] {
            0x81 => (usize::from(der[2]), 3),
            n => (usize::from(n), 2),
        };
        assert_eq!(der.len(), length + header, "{algorithm}");
    }
    assert_eq!(spki(&[1; 57], None), None);
}

#[test]
fn trace_only_exposes_public_traffic() {
    let (c, _) = begin(get(vec![], Verify::Discouraged), &NO_PIN);
    assert!(!c.private(CTAP_GET_ASSERTION));
    assert!(c.private(CTAP_CLIENT_PIN));
    assert!(c.private(rsk_fido::consts::CTAP_LARGE_BLOBS));
    assert!(c.public_reply(CTAP_GET_ASSERTION, &[0, 0xa0]));
    for (cmd, k) in [
        (CTAP_MAKE_CREDENTIAL, 5),
        (CTAP_GET_ASSERTION, 7),
        (CTAP_GET_NEXT_ASSERTION, 7),
    ] {
        assert!(!c.public_reply(
            cmd,
            &ok(|e| {
                e.map(1)?.u8(k)?.bytes(&[2; 32])?;
                Ok(())
            })
        ));
        assert!(!c.public_reply(cmd, &[0, 0xa1]));
    }
    let mut request = get(vec![], Verify::Discouraged);
    request.ext.cred = Some(vec![]);
    let (c, _) = begin(request, &NO_PIN);
    assert!(c.private(CTAP_GET_ASSERTION));
}

#[test]
fn prf_salts_are_encrypted_and_authenticated_with_the_agreed_key() {
    let mut r = get(vec![], Verify::Required);
    r.ext.salts = vec![0x3c; 64];
    r.ext.iv = [9; 16];
    let (_, request, c) = verified(r);
    assert!(c.private(CTAP_GET_ASSERTION));
    let ext = value(&request, 4).unwrap();
    let mut d = Decoder::new(&ext);
    assert_eq!(d.map().unwrap(), Some(1));
    assert_eq!(d.str().unwrap(), "hmac-secret");
    assert_eq!(d.map().unwrap(), Some(4));
    assert_eq!(d.u8().unwrap(), 1);
    d.skip().unwrap();
    assert_eq!(d.u8().unwrap(), 2);
    let encrypted = d.bytes().unwrap();
    let (x, y) = pinproto::public_xy(&PLATFORM).unwrap();
    let mut shared = Secret::<[u8; 64]>::zeroed();
    pinproto::ecdh(PROTO, &DEVICE, &x, &y, shared.expose_mut()).unwrap();
    let mut salts = [0; 64];
    pinproto::decrypt(PROTO, shared.expose(), encrypted, &mut salts).unwrap();
    assert_eq!(salts, [0x3c; 64]);
    let mut tag = [0; 32];
    pinproto::authenticate(PROTO, shared.expose(), encrypted, &mut tag).unwrap();
    assert_eq!(d.u8().unwrap(), 3);
    assert_eq!(d.bytes().unwrap(), tag);
    assert_eq!(d.u8().unwrap(), 4);
    assert_eq!(d.u8().unwrap(), PROTO_ID);
}

#[test]
fn required_blob_storage_cannot_silently_disappear() {
    let mut r = create(true, Verify::Discouraged);
    r.ext.large = Large::Required;
    assert_eq!(begin(r, &NO_PIN).1, Err(Failure::Status(0x2b)));
}
