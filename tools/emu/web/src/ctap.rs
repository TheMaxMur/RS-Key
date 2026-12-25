// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! What a browser says to a key for one WebAuthn call, as a machine that takes
//! each CTAP reply and yields the next request. The PIN is typed on the key's own
//! screen, so none of these requests carries one.

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

#[path = "extensions.rs"]
mod extensions;
use extensions::Blobs;
pub use extensions::{Blob, Extensions, Large};

use minicbor::data::Type;
use minicbor::{Decoder, Encoder};
use rsk_crypto::pinproto::{self, PinProto};
use rsk_fido::consts::{
    CTAP_CLIENT_PIN, CTAP_GET_ASSERTION, CTAP_GET_INFO, CTAP_GET_NEXT_ASSERTION,
    CTAP_MAKE_CREDENTIAL,
};
use rsk_fido::state::{PERM_GA, PERM_MC};
use rsk_secret::Secret;

const PROTO: PinProto = PinProto::Two;
const PROTO_ID: u8 = 2;
/// authenticatorClientPIN getKeyAgreement and
/// getPinUvAuthTokenUsingUvWithPermissions, CTAP 2.1 §6.5.5.
const GET_KEY_AGREEMENT: u8 = 0x02;
const GET_TOKEN_USING_UV: u8 = 0x06;
const COSE_ECDH_ES_HKDF_256: i8 = -25;
const NO_CREDENTIALS: u8 = 0x2E;
/// What getInfo leaves unsaid when a key omits the member, CTAP 2.1 §6.4.
const DEFAULT_MAX_MESSAGE: usize = 1024;
const TOKEN_LEN: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// The key's own status byte.
    Status(u8),
    /// Verification is required, and the key has no PIN to verify with.
    NoVerification,
    TooLarge,
    Malformed(String),
}

impl From<minicbor::decode::Error> for Failure {
    fn from(e: minicbor::decode::Error) -> Self {
        Self::Malformed(e.to_string())
    }
}

fn malformed(why: &str) -> Failure {
    Failure::Malformed(why.into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verify {
    Required,
    Preferred,
    Discouraged,
}

pub struct User {
    pub id: Vec<u8>,
    pub name: String,
    pub display_name: String,
}

pub enum Kind {
    Create {
        rp_name: String,
        user: User,
        algorithms: Vec<i32>,
        discoverable: bool,
    },
    Get,
}

pub struct Request {
    pub kind: Kind,
    pub rp_id: String,
    pub client_data_hash: [u8; 32],
    /// excludeCredentials of a create, allowCredentials of a get.
    pub credentials: Vec<Vec<u8>>,
    pub verify: Verify,
    pub ext: Extensions,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Created {
    pub format: String,
    pub auth_data: Vec<u8>,
    /// The attestation statement's own CBOR.
    pub statement: Vec<u8>,
    pub supported: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Assertion {
    pub credential: Vec<u8>,
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user: Option<Vec<u8>>,
    pub user_name: String,
    pub blob: Blob,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Created(Created),
    Assertions(Vec<Assertion>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    Send(Vec<u8>),
    Done(Answer),
}

struct Info {
    blob_key: bool,
    direct_blob: bool,
    /// Built-in verification: absent, unconfigured or ready.
    uv: Option<bool>,
    pin_set: bool,
    always_uv: bool,
    uv_not_required: bool,
    max_message: usize,
    max_list: usize,
    max_id: usize,
}

enum Stage {
    Info,
    Agreement {
        verify: bool,
    },
    Read(Blobs),
    Written(Vec<Assertion>),
    Token(Secret<[u8; 64]>),
    /// Looking for a listed credential, this many chunks in.
    Probe(usize),
    Last,
    Next {
        left: u64,
        found: Vec<Assertion>,
    },
}

pub struct Ceremony {
    request: Request,
    scalar: Secret<[u8; 32]>,
    token: Option<Secret<[u8; TOKEN_LEN]>>,
    max_message: usize,
    max_list: usize,
    stage: Stage,
    pub shared: Option<Secret<[u8; 64]>>,
    blob_keys: Vec<Option<Secret<[u8; 32]>>>,
}

fn encode(
    command: u8,
    f: impl FnOnce(
        &mut Encoder<Vec<u8>>,
    ) -> Result<(), minicbor::encode::Error<std::convert::Infallible>>,
) -> Result<Vec<u8>, Failure> {
    let mut e = Encoder::new(vec![command]);
    f(&mut e).map_err(|e| Failure::Malformed(e.to_string()))?;
    Ok(e.into_writer())
}

/// The members of a definite CBOR map, each value at its own decoder.
fn members<'a, K>(
    d: &mut Decoder<'a>,
    key: impl Fn(&mut Decoder<'a>) -> Result<K, minicbor::decode::Error>,
    mut each: impl FnMut(K, &mut Decoder<'a>) -> Result<(), Failure>,
) -> Result<(), Failure> {
    let n = d.map()?.ok_or_else(|| malformed("indefinite map"))?;
    for _ in 0..n {
        let k = key(d)?;
        let mut value = d.clone();
        d.skip()?;
        each(k, &mut value)?;
    }
    Ok(())
}

fn length(d: &mut Decoder) -> Result<usize, Failure> {
    usize::try_from(d.u64()?).map_err(|_| malformed("impossible length"))
}

fn info(reply: &[u8]) -> Result<Info, Failure> {
    let mut info = Info {
        blob_key: false,
        direct_blob: false,
        uv: None,
        pin_set: false,
        always_uv: false,
        uv_not_required: false,
        max_message: DEFAULT_MAX_MESSAGE,
        max_list: usize::MAX,
        max_id: usize::MAX,
    };
    let mut d = Decoder::new(reply);
    members(
        &mut d,
        |d| d.u32(),
        |k, v| {
            match k {
                0x02 => {
                    let len = v.array()?.ok_or_else(|| malformed("extension list"))?;
                    for _ in 0..len {
                        match v.str()? {
                            "largeBlobKey" => info.blob_key = true,
                            "largeBlob" => info.direct_blob = true,
                            _ => {}
                        }
                    }
                }
                0x04 => members(
                    v,
                    |d| d.str(),
                    |name, v| {
                        match name {
                            "uv" => info.uv = Some(v.bool()?),
                            "clientPin" => info.pin_set = v.bool()?,
                            "alwaysUv" => info.always_uv = v.bool()?,
                            "makeCredUvNotRqd" => info.uv_not_required = v.bool()?,
                            _ => {}
                        }
                        Ok(())
                    },
                )?,
                0x05 => info.max_message = length(v)?,
                0x07 => info.max_list = length(v)?.max(1),
                0x08 => info.max_id = length(v)?,
                _ => {}
            }
            Ok(())
        },
    )?;
    Ok(info)
}

impl Ceremony {
    /// `scalar` is this call's fresh platform key; the bytes returned go first.
    pub fn begin(request: Request, scalar: [u8; 32]) -> (Self, Vec<u8>) {
        let ceremony = Self {
            request,
            scalar: Secret::new(scalar),
            token: None,
            max_message: DEFAULT_MAX_MESSAGE,
            max_list: usize::MAX,
            stage: Stage::Info,
            shared: None,
            blob_keys: Vec::new(),
        };
        (ceremony, vec![CTAP_GET_INFO])
    }

    pub fn reply(&mut self, message: &[u8]) -> Result<Step, Failure> {
        let (&status, body) = message
            .split_first()
            .ok_or_else(|| malformed("empty reply"))?;
        let stage = std::mem::replace(&mut self.stage, Stage::Last);
        if let Stage::Probe(chunk) = stage {
            return self.probed(chunk, status, body);
        }
        if status != 0 {
            return Err(Failure::Status(status));
        }
        match stage {
            Stage::Info => self.informed(&info(body)?),
            Stage::Agreement { verify } => self.agreed(body, verify),
            Stage::Read(blobs) => self.read_blobs(body, blobs),
            Stage::Written(mut found) => {
                if let [a] = found.as_mut_slice() {
                    a.blob = Blob::Written(true);
                }
                Ok(Step::Done(Answer::Assertions(found)))
            }
            Stage::Token(shared) => {
                self.token = Some(token(shared.expose(), body)?);
                self.select()
            }
            Stage::Probe(_) | Stage::Last => self.finished(body),
            Stage::Next { left, mut found } => {
                self.remember_key(body)?;
                found.push(assertion(body)?.0);
                self.another(left, found)
            }
        }
    }

    pub fn private(&self, command: u8) -> bool {
        match command {
            CTAP_GET_INFO => false,
            CTAP_MAKE_CREDENTIAL | CTAP_GET_ASSERTION | CTAP_GET_NEXT_ASSERTION => {
                self.token.is_some()
                    || self
                        .request
                        .ext
                        .count(matches!(self.request.kind, Kind::Create { .. }))
                        != 0
            }
            _ => true,
        }
    }

    pub fn public_reply(&self, command: u8, message: &[u8]) -> bool {
        if self.private(command) {
            return false;
        }
        let Some((&0, body)) = message.split_first() else {
            return message.len() == 1;
        };
        let key = match command {
            CTAP_MAKE_CREDENTIAL => 5,
            CTAP_GET_ASSERTION | CTAP_GET_NEXT_ASSERTION => 7,
            _ => return true,
        };
        let mut d = Decoder::new(body);
        let mut safe = true;
        members(
            &mut d,
            |d| d.u32(),
            |k, _| {
                safe &= k != key;
                Ok(())
            },
        )
        .is_ok()
            && d.position() == body.len()
            && safe
    }

    fn informed(&mut self, info: &Info) -> Result<Step, Failure> {
        self.max_message = info.max_message;
        self.max_list = info.max_list;
        let listed = !self.request.credentials.is_empty();
        self.request.credentials.retain(|c| c.len() <= info.max_id);
        let get = matches!(self.request.kind, Kind::Get);
        // An emptied allow list must not turn into a search for any passkey.
        if get && listed && self.request.credentials.is_empty() {
            return Err(Failure::Status(NO_CREDENTIALS));
        }
        let needs_uv = match self.request.kind {
            Kind::Create { discoverable, .. } => {
                info.pin_set && (discoverable || !info.uv_not_required)
            }
            Kind::Get => false,
        };
        let ext = &mut self.request.ext;
        ext.direct = info.direct_blob;
        if !info.direct_blob
            && (!info.blob_key
                || matches!(
                    self.request.kind,
                    Kind::Create {
                        discoverable: false,
                        ..
                    }
                ))
        {
            if matches!(ext.large, Large::Required) {
                return Err(Failure::Status(
                    rsk_fido::CtapError::UnsupportedOption as u8,
                ));
            }
            ext.large = Large::None;
        }
        let ready = info.uv == Some(true);
        let verify = match self.request.verify {
            Verify::Required => true,
            Verify::Preferred => ready || needs_uv,
            Verify::Discouraged => needs_uv || (info.always_uv && ready),
        };
        let verify = verify || (ext.legacy_write() && (info.pin_set || info.always_uv));
        if !verify && ext.salts.is_empty() {
            return self.select();
        }
        if verify && !ready {
            return Err(Failure::NoVerification);
        }
        self.stage = Stage::Agreement { verify };
        encode(CTAP_CLIENT_PIN, |e| {
            e.map(2)?
                .u8(1)?
                .u8(PROTO_ID)?
                .u8(2)?
                .u8(GET_KEY_AGREEMENT)?;
            Ok(())
        })
        .map(Step::Send)
    }

    fn agreed(&mut self, body: &[u8], verify: bool) -> Result<Step, Failure> {
        let (mut x, mut y) = (None, None);
        members(
            &mut Decoder::new(body),
            |d| d.u32(),
            |k, v| {
                if k != 1 {
                    return Ok(());
                }
                members(
                    v,
                    |d| d.i32(),
                    |k, v| {
                        match k {
                            -2 => x = <[u8; 32]>::try_from(v.bytes()?).ok(),
                            -3 => y = <[u8; 32]>::try_from(v.bytes()?).ok(),
                            _ => {}
                        }
                        Ok(())
                    },
                )
            },
        )?;
        let (Some(x), Some(y)) = (x, y) else {
            return Err(malformed("no key agreement key"));
        };
        let mut shared = Secret::<[u8; 64]>::zeroed();
        pinproto::ecdh(PROTO, self.scalar.expose(), &x, &y, shared.expose_mut())
            .map_err(|_| malformed("bad key agreement key"))?;
        let (x, y) = pinproto::public_xy(self.scalar.expose())
            .ok_or_else(|| malformed("unusable platform key"))?;
        if !self.request.ext.salts.is_empty() {
            self.request.ext.encrypt(shared.expose(), x, y)?;
            let mut retained = Secret::zeroed();
            retained.expose_mut().copy_from_slice(shared.expose());
            self.shared = Some(retained);
        }
        if !verify {
            return self.select();
        }
        self.stage = Stage::Token(shared);
        let permissions = match self.request.kind {
            // A long exclude list is probed with silent assertions.
            Kind::Create { .. } => PERM_MC | PERM_GA,
            Kind::Get if self.request.ext.legacy_write() => PERM_GA | rsk_fido::state::PERM_LBW,
            Kind::Get => PERM_GA,
        };
        let rp_id = &self.request.rp_id;
        encode(CTAP_CLIENT_PIN, |e| {
            e.map(5)?.u8(1)?.u8(PROTO_ID)?;
            e.u8(2)?.u8(GET_TOKEN_USING_UV)?;
            e.u8(3)?.map(5)?;
            e.u8(1)?.u8(2)?.u8(3)?.i8(COSE_ECDH_ES_HKDF_256)?;
            e.i8(-1)?.u8(1)?.i8(-2)?.bytes(&x)?.i8(-3)?.bytes(&y)?;
            e.u8(9)?.u8(permissions)?.u8(10)?.str(rp_id)?;
            Ok(())
        })
        .map(Step::Send)
    }

    /// Send the request itself, or first find which listed credential is here when
    /// the list is longer than one message may carry.
    fn select(&mut self) -> Result<Step, Failure> {
        if self.request.credentials.len() > self.max_list {
            return self.probe(0);
        }
        self.last()
    }

    fn probe(&mut self, chunk: usize) -> Result<Step, Failure> {
        let list = self.request.credentials.chunks(self.max_list).nth(chunk);
        let message = self.get(list.unwrap_or_default(), false)?;
        self.stage = Stage::Probe(chunk);
        self.sized(message)
    }

    fn probed(&mut self, chunk: usize, status: u8, body: &[u8]) -> Result<Step, Failure> {
        match status {
            0 => self.request.credentials = vec![assertion(body)?.0.credential],
            NO_CREDENTIALS => {
                if (chunk + 1) * self.max_list < self.request.credentials.len() {
                    return self.probe(chunk + 1);
                }
                // The key still asks its person before it answers that none is here.
                self.request.credentials.truncate(self.max_list);
            }
            other => return Err(Failure::Status(other)),
        }
        self.last()
    }

    fn last(&mut self) -> Result<Step, Failure> {
        self.stage = Stage::Last;
        let message = match &self.request.kind {
            Kind::Create {
                rp_name,
                user,
                algorithms,
                discoverable,
            } => self.create(rp_name, user, algorithms, *discoverable)?,
            Kind::Get => self.get(&self.request.credentials, true)?,
        };
        self.sized(message)
    }

    fn sized(&self, message: Vec<u8>) -> Result<Step, Failure> {
        if message.len() > self.max_message {
            return Err(Failure::TooLarge);
        }
        Ok(Step::Send(message))
    }

    fn proof(&self) -> Result<Option<[u8; 32]>, Failure> {
        let Some(token) = &self.token else {
            return Ok(None);
        };
        let mut tag = [0; 32];
        pinproto::authenticate(
            PROTO,
            token.expose(),
            &self.request.client_data_hash,
            &mut tag,
        )
        .map_err(|_| malformed("authentication failed"))?;
        Ok(Some(tag))
    }

    fn create(
        &self,
        rp_name: &str,
        user: &User,
        algorithms: &[i32],
        discoverable: bool,
    ) -> Result<Vec<u8>, Failure> {
        let (r, proof) = (&self.request, self.proof()?);
        let exclude = !r.credentials.is_empty();
        let ext = r.ext.count(true);
        encode(CTAP_MAKE_CREDENTIAL, |e| {
            e.map(5 + u64::from(ext > 0) + u64::from(exclude) + 2 * u64::from(proof.is_some()))?;
            e.u8(1)?.bytes(&r.client_data_hash)?;
            e.u8(2)?.map(2)?;
            e.str("id")?.str(&r.rp_id)?.str("name")?.str(rp_name)?;
            e.u8(3)?.map(3)?.str("id")?.bytes(&user.id)?;
            e.str("name")?.str(&user.name)?;
            e.str("displayName")?.str(&user.display_name)?;
            e.u8(4)?.array(algorithms.len() as u64)?;
            for alg in algorithms {
                e.map(2)?.str("alg")?.i32(*alg)?;
                e.str("type")?.str("public-key")?;
            }
            if exclude {
                e.u8(5)?;
                descriptors(e, &r.credentials)?;
            }
            if ext > 0 {
                e.u8(6)?;
                r.ext.encode(e, true)?;
            }
            e.u8(7)?.map(1)?.str("rk")?.bool(discoverable)?;
            if let Some(tag) = &proof {
                e.u8(8)?.bytes(tag)?.u8(9)?.u8(PROTO_ID)?;
            }
            Ok(())
        })
    }

    fn get(&self, list: &[Vec<u8>], presence: bool) -> Result<Vec<u8>, Failure> {
        let (r, proof) = (&self.request, self.proof()?);
        let ext = presence && r.ext.count(false) > 0;
        encode(CTAP_GET_ASSERTION, |e| {
            e.map(
                3 + u64::from(ext) + u64::from(!list.is_empty()) + 2 * u64::from(proof.is_some()),
            )?;
            e.u8(1)?.str(&r.rp_id)?.u8(2)?.bytes(&r.client_data_hash)?;
            if !list.is_empty() {
                e.u8(3)?;
                descriptors(e, list)?;
            }
            if ext {
                e.u8(4)?;
                r.ext.encode(e, false)?;
            }
            e.u8(5)?.map(1)?.str("up")?.bool(presence)?;
            if let Some(tag) = &proof {
                e.u8(6)?.bytes(tag)?.u8(7)?.u8(PROTO_ID)?;
            }
            Ok(())
        })
    }

    fn finished(&mut self, body: &[u8]) -> Result<Step, Failure> {
        if matches!(self.request.kind, Kind::Create { .. }) {
            return Ok(Step::Done(Answer::Created(created(body)?)));
        }
        self.remember_key(body)?;
        let (mut first, count) = assertion(body)?;
        // A key may leave out the only listed credential, CTAP 2.1 §6.2.3.
        if first.credential.is_empty()
            && let [only] = self.request.credentials.as_slice()
        {
            first.credential.clone_from(only);
        }
        if count == 0 || count > u64::from(rsk_fido::consts::MAX_RESIDENT_CREDENTIALS) {
            return Err(malformed("invalid assertion count"));
        }
        self.another(count.saturating_sub(1), vec![first])
    }

    fn another(&mut self, left: u64, found: Vec<Assertion>) -> Result<Step, Failure> {
        if left == 0 {
            return self.after_assertions(found);
        }
        self.stage = Stage::Next {
            left: left - 1,
            found,
        };
        Ok(Step::Send(vec![CTAP_GET_NEXT_ASSERTION]))
    }
}

fn descriptors(
    e: &mut Encoder<Vec<u8>>,
    ids: &[Vec<u8>],
) -> Result<(), minicbor::encode::Error<std::convert::Infallible>> {
    e.array(ids.len() as u64)?;
    for id in ids {
        e.map(2)?.str("id")?.bytes(id)?;
        e.str("type")?.str("public-key")?;
    }
    Ok(())
}

fn token(shared: &[u8], body: &[u8]) -> Result<Secret<[u8; TOKEN_LEN]>, Failure> {
    let mut token = Secret::<[u8; TOKEN_LEN]>::zeroed();
    let mut size = 0;
    members(
        &mut Decoder::new(body),
        |d| d.u32(),
        |k, v| {
            if k == 2 {
                size = pinproto::decrypt(PROTO, shared, v.bytes()?, token.expose_mut())
                    .map_err(|_| malformed("bad verification token"))?;
            }
            Ok(())
        },
    )?;
    if size != TOKEN_LEN {
        return Err(malformed("bad verification token"));
    }
    Ok(token)
}

fn created(body: &[u8]) -> Result<Created, Failure> {
    let mut supported = false;
    let (mut format, mut auth_data, mut statement) = (None, None, None);
    members(
        &mut Decoder::new(body),
        |d| d.u32(),
        |k, v| {
            match k {
                1 => format = Some(v.str()?.to_owned()),
                5 => supported = v.bytes()?.len() == 32,
                6 => supported = extensions::direct(v)?.supported,
                2 => auth_data = Some(v.bytes()?.to_vec()),
                3 => {
                    let from = v.position();
                    v.skip()?;
                    statement = v.input().get(from..v.position()).map(<[u8]>::to_vec);
                }
                _ => {}
            }
            Ok(())
        },
    )?;
    match (format, auth_data, statement) {
        (Some(format), Some(auth_data), Some(statement)) => Ok(Created {
            format,
            auth_data,
            statement,
            supported,
        }),
        _ => Err(malformed("incomplete makeCredential reply")),
    }
}

/// One assertion, and how many the key holds for the site.
fn assertion(body: &[u8]) -> Result<(Assertion, u64), Failure> {
    let mut a = Assertion::default();
    let mut count = 1;
    members(
        &mut Decoder::new(body),
        |d| d.u32(),
        |k, v| {
            match k {
                1 => members(
                    v,
                    |d| d.str(),
                    |name, v| {
                        if name == "id" {
                            a.credential = v.bytes()?.to_vec();
                        }
                        Ok(())
                    },
                )?,
                2 => a.auth_data = v.bytes()?.to_vec(),
                3 => a.signature = v.bytes()?.to_vec(),
                4 => members(
                    v,
                    |d| d.str(),
                    |name, v| {
                        match name {
                            "id" => a.user = Some(v.bytes()?.to_vec()),
                            "name" if v.datatype()? == Type::String => {
                                a.user_name = v.str()?.to_owned()
                            }
                            _ => {}
                        }
                        Ok(())
                    },
                )?,
                5 => count = v.u64()?,
                8 => a.blob = extensions::direct(v)?.blob,
                _ => {}
            }
            Ok(())
        },
    )?;
    if a.auth_data.is_empty() || a.signature.is_empty() {
        return Err(malformed("incomplete getAssertion reply"));
    }
    Ok((a, count))
}

impl Created {
    /// The WebAuthn attestation object; without attestation the statement is empty.
    pub fn attestation_object(&self, attested: bool) -> Vec<u8> {
        const EMPTY_MAP: u8 = 0xA0;
        let (format, statement) = if attested {
            (self.format.as_str(), self.statement.as_slice())
        } else {
            ("none", [EMPTY_MAP].as_slice())
        };
        let mut e = Encoder::new(Vec::new());
        let head = e
            .map(3)
            .and_then(|e| e.str("fmt")?.str(format)?.str("attStmt"));
        debug_assert!(head.is_ok());
        e.writer_mut().extend_from_slice(statement);
        let tail = e.str("authData").and_then(|e| e.bytes(&self.auth_data));
        debug_assert!(tail.is_ok());
        e.into_writer()
    }

    pub fn credential(&self) -> Result<Credential, Failure> {
        const ID_LEN_AT: usize = 32 + 1 + 4 + 16;
        let short = || malformed("short authenticator data");
        let data = &self.auth_data;
        let &[high, low] = data.get(ID_LEN_AT..ID_LEN_AT + 2).ok_or_else(short)? else {
            return Err(short());
        };
        let end = ID_LEN_AT + 2 + usize::from(u16::from_be_bytes([high, low]));
        let id = data.get(ID_LEN_AT + 2..end).ok_or_else(short)?.to_vec();
        let (mut algorithm, mut x, mut y) = (0, None, None);
        let mut key = Decoder::new(data.get(end..).ok_or_else(short)?);
        members(
            &mut key,
            |d| d.i32(),
            |k, v| {
                match (k, v.datatype()?) {
                    (3, _) => algorithm = v.i32()?,
                    (-2, Type::Bytes) => x = Some(v.bytes()?),
                    (-3, Type::Bytes) => y = Some(v.bytes()?),
                    _ => {}
                }
                Ok(())
            },
        )?;
        Ok(Credential {
            id,
            algorithm,
            spki: x.and_then(|x| spki(x, y)),
        })
    }
}

pub struct Credential {
    pub id: Vec<u8>,
    pub algorithm: i32,
    /// SubjectPublicKeyInfo, for the key types WebCrypto can import.
    pub spki: Option<Vec<u8>>,
}

fn spki(x: &[u8], y: Option<&[u8]>) -> Option<Vec<u8>> {
    const ED25519: &[u8] = &[
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    const P256: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08,
        0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    ];
    const P384: &[u8] = &[
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05,
        0x2B, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00, 0x04,
    ];
    const P521: &[u8] = &[
        0x30, 0x81, 0x9B, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06,
        0x05, 0x2B, 0x81, 0x04, 0x00, 0x23, 0x03, 0x81, 0x86, 0x00, 0x04,
    ];
    let prefix = match (x.len(), y.map(<[u8]>::len)) {
        (32, None) => ED25519,
        (32, Some(32)) => P256,
        (48, Some(48)) => P384,
        (66, Some(66)) => P521,
        _ => return None,
    };
    Some([prefix, x, y.unwrap_or_default()].concat())
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "a test's fixture is its own bound, and a panic is its failure report"
)]
#[path = "ctap_tests.rs"]
mod tests;
