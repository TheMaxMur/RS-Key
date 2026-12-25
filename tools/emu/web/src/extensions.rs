// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

// CTAP 2.2 §12.5 and §6.10, plus the alternative 2.3 largeBlob extension.
use super::*;
use rsk_crypto::{aes256gcm_decrypt, aes256gcm_encrypt, sha256};
use rsk_fido::consts::{CTAP_LARGE_BLOBS, MAX_LARGE_BLOB_SIZE};

type Encoded = Result<(), minicbor::encode::Error<std::convert::Infallible>>;

#[derive(Default)]
pub enum Large {
    #[default]
    None,
    Preferred,
    Required,
    Read,
    Write {
        compressed: Vec<u8>,
        size: u32,
        nonce: [u8; 12],
    },
}

#[derive(Default, Debug, PartialEq, Eq)]
pub enum Blob {
    #[default]
    Absent,
    Written(bool),
    Data(Vec<u8>, u32),
}

#[derive(Default)]
pub struct Extensions {
    pub cred: Option<Vec<u8>>,
    pub hmac: bool,
    pub salts: Vec<u8>,
    pub iv: [u8; 16],
    pub large: Large,
    pub(super) direct: bool,
    encrypted: Option<Salt>,
}

struct Salt {
    x: [u8; 32],
    y: [u8; 32],
    data: Vec<u8>,
    tag: [u8; 32],
}

impl Extensions {
    pub(super) fn encrypt(
        &mut self,
        shared: &[u8; 64],
        x: [u8; 32],
        y: [u8; 32],
    ) -> Result<(), Failure> {
        let mut data = vec![0; self.iv.len() + self.salts.len()];
        pinproto::encrypt(PROTO, shared, &self.iv, &self.salts, &mut data)
            .map_err(|_| malformed("PRF salts"))?;
        let mut tag = [0; 32];
        pinproto::authenticate(PROTO, shared, &data, &mut tag)
            .map_err(|_| malformed("PRF authentication"))?;
        self.encrypted = Some(Salt { x, y, data, tag });
        Ok(())
    }

    pub(super) fn legacy_write(&self) -> bool {
        !self.direct && matches!(self.large, Large::Write { .. })
    }

    pub(super) fn count(&self, create: bool) -> u64 {
        u64::from(self.cred.is_some())
            + u64::from(create && self.hmac)
            + u64::from(self.encrypted.is_some())
            + u64::from(!matches!(self.large, Large::None))
    }

    pub(super) fn encode(&self, e: &mut Encoder<Vec<u8>>, create: bool) -> Encoded {
        e.map(self.count(create))?;
        if let Some(cred) = &self.cred {
            e.str("credBlob")?;
            if create {
                e.bytes(cred)?;
            } else {
                e.bool(true)?;
            }
        }
        let blob = !matches!(self.large, Large::None);
        if blob && self.direct {
            e.str("largeBlob")?;
            match &self.large {
                Large::Write {
                    compressed, size, ..
                } => {
                    e.map(2)?
                        .str("write")?
                        .bytes(compressed)?
                        .str("originalSize")?
                        .u32(*size)?;
                }
                Large::Read => {
                    e.map(1)?.str("read")?.bool(true)?;
                }
                want => {
                    e.map(1)?
                        .str("support")?
                        .str(if matches!(want, Large::Required) {
                            "required"
                        } else {
                            "preferred"
                        })?;
                }
            }
        }
        if create && self.hmac {
            e.str("hmac-secret")?.bool(true)?;
        }
        if !create {
            self.salt(e, "hmac-secret")?;
        }
        if blob && !self.direct {
            e.str("largeBlobKey")?.bool(true)?;
        }
        if create {
            self.salt(e, "hmac-secret-mc")?;
        }
        Ok(())
    }

    fn salt(&self, e: &mut Encoder<Vec<u8>>, name: &str) -> Encoded {
        if let Some(Salt { x, y, data, tag }) = &self.encrypted {
            e.str(name)?.map(4)?.u8(1)?.map(5)?;
            e.u8(1)?.u8(2)?.u8(3)?.i8(COSE_ECDH_ES_HKDF_256)?;
            e.i8(-1)?.u8(1)?.i8(-2)?.bytes(x)?.i8(-3)?.bytes(y)?;
            e.u8(2)?
                .bytes(data)?
                .u8(3)?
                .bytes(tag)?
                .u8(4)?
                .u8(PROTO_ID)?;
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Direct {
    pub supported: bool,
    pub blob: Blob,
}

pub(super) fn direct(d: &mut Decoder) -> Result<Direct, Failure> {
    let mut out = Direct::default();
    let (mut data, mut size) = (None, None);
    members(
        d,
        |d| d.str(),
        |name, v| {
            if name == "largeBlob" {
                members(
                    v,
                    |d| d.str(),
                    |k, v| {
                        match k {
                            "supported" => out.supported = v.bool()?,
                            "written" => out.blob = Blob::Written(v.bool()?),
                            "blob" => data = Some(v.bytes()?.to_vec()),
                            "originalSize" => size = Some(v.u32()?),
                            _ => {}
                        }
                        Ok(())
                    },
                )?;
            }
            Ok(())
        },
    )?;
    if let (Some(b), Some(n)) = (data, size) {
        out.blob = Blob::Data(b, n);
    }
    Ok(out)
}

pub(super) struct Blobs(pub Vec<Assertion>);

fn aad(n: u64) -> Vec<u8> {
    [b"blob".as_slice(), &n.to_le_bytes()].concat()
}

fn open(d: &mut Decoder, key: &[u8; 32]) -> Result<Option<(Vec<u8>, u32)>, Failure> {
    let (mut cipher, mut nonce, mut size) = (None, None, None);
    members(
        d,
        |d| d.u32(),
        |k, v| {
            match k {
                1 => cipher = Some(v.bytes()?),
                2 => nonce = Some(v.bytes()?),
                3 => size = Some(v.u64()?),
                _ => {}
            }
            Ok(())
        },
    )?;
    let (Some(cipher), Some(nonce), Some(size)) = (cipher, nonce, size) else {
        return Ok(None);
    };
    let (Some((body, tag)), Ok(nonce)) = (cipher.split_last_chunk::<16>(), nonce.try_into()) else {
        return Ok(None);
    };
    let mut data = body.to_vec();
    if aes256gcm_decrypt(key, nonce, &aad(size), &mut data, tag).is_err() {
        return Ok(None);
    }
    Ok(Some((
        data,
        u32::try_from(size).map_err(|_| malformed("blob size"))?,
    )))
}

// Keep every other credential's encoded entry byte for byte. Never overwrite a damaged array.
fn update(
    array: &[u8],
    keys: &[Option<Secret<[u8; 32]>>],
    found: &mut [Assertion],
    op: &Large,
) -> Result<Option<Vec<u8>>, Failure> {
    let body = if array.is_empty() {
        &[0x80][..]
    } else {
        let (body, digest) = array
            .split_last_chunk::<16>()
            .ok_or_else(|| malformed("short large blob array"))?;
        if !sha256(body).starts_with(digest) {
            return Err(malformed("large blob integrity check failed"));
        }
        body
    };
    let mut d = Decoder::new(body);
    let mut keep = Vec::new();
    let mut count = 0u64;
    let n = d.array()?.ok_or_else(|| malformed("large blob array"))?;
    for _ in 0..n {
        let mut owner = false;
        let start = d.position();
        for (key, a) in keys.iter().zip(found.iter_mut()) {
            if let Some(k) = key
                && let Some((b, n)) = open(&mut d.clone(), k.expose())?
            {
                a.blob = Blob::Data(b, n);
                owner = true;
                break;
            }
        }
        d.skip()?;
        if !owner {
            keep.extend_from_slice(
                body.get(start..d.position())
                    .ok_or_else(|| malformed("entry"))?,
            );
            count += 1;
        }
    }
    if d.position() != body.len() {
        return Err(malformed("trailing bytes in large blob array"));
    }
    let Large::Write {
        compressed,
        size,
        nonce,
    } = op
    else {
        return Ok(None);
    };
    let [Some(key)] = keys else {
        return Err(malformed("one large blob key required"));
    };
    let mut sealed = compressed.clone();
    let tag = aes256gcm_encrypt(key.expose(), nonce, &aad(u64::from(*size)), &mut sealed);
    sealed.extend_from_slice(&tag);
    let mut e = Encoder::new(Vec::new());
    let write = |e: &mut Encoder<Vec<u8>>| -> Encoded {
        e.array(count + 1)?;
        e.writer_mut().extend_from_slice(&keep);
        e.map(3)?
            .u8(1)?
            .bytes(&sealed)?
            .u8(2)?
            .bytes(nonce)?
            .u8(3)?
            .u32(*size)?;
        Ok(())
    };
    write(&mut e).map_err(|err| Failure::Malformed(err.to_string()))?;
    let mut array = e.into_writer();
    let digest = sha256(&array);
    array.extend_from_slice(
        digest
            .first_chunk::<16>()
            .ok_or_else(|| malformed("digest"))?,
    );
    Ok(Some(array))
}

impl Ceremony {
    pub(super) fn remember_key(&mut self, body: &[u8]) -> Result<(), Failure> {
        if self.request.ext.direct || matches!(self.request.ext.large, Large::None) {
            return Ok(());
        }
        let mut key = None;
        members(
            &mut Decoder::new(body),
            |d| d.u32(),
            |k, v| {
                if k == 7 {
                    let mut bytes = Secret::<[u8; 32]>::zeroed();
                    let value: &[u8; 32] = v
                        .bytes()?
                        .try_into()
                        .map_err(|_| malformed("large blob key"))?;
                    bytes.expose_mut().copy_from_slice(value);
                    key = Some(bytes);
                }
                Ok(())
            },
        )?;
        self.blob_keys.push(key);
        Ok(())
    }

    pub(super) fn after_assertions(&mut self, found: Vec<Assertion>) -> Result<Step, Failure> {
        if !self.blob_keys.iter().any(Option::is_some) {
            return Ok(Step::Done(Answer::Assertions(found)));
        }
        // RS-Key's entire array fits in one CTAP fragment.
        if self.max_message.saturating_sub(64) < MAX_LARGE_BLOB_SIZE {
            return Err(Failure::TooLarge);
        }
        self.stage = Stage::Read(Blobs(found));
        encode(CTAP_LARGE_BLOBS, |e| {
            e.map(2)?
                .u8(1)?
                .u64(MAX_LARGE_BLOB_SIZE as u64)?
                .u8(3)?
                .u8(0)?;
            Ok(())
        })
        .map(Step::Send)
    }

    pub(super) fn read_blobs(
        &mut self,
        body: &[u8],
        Blobs(mut found): Blobs,
    ) -> Result<Step, Failure> {
        let mut fragment = None;
        members(
            &mut Decoder::new(body),
            |d| d.u32(),
            |k, v| {
                if k == 1 {
                    fragment = Some(v.bytes()?);
                }
                Ok(())
            },
        )?;
        let data = fragment.ok_or_else(|| malformed("missing large blob array"))?;
        let Some(array) = update(data, &self.blob_keys, &mut found, &self.request.ext.large)?
        else {
            return Ok(Step::Done(Answer::Assertions(found)));
        };
        if array.len() > MAX_LARGE_BLOB_SIZE {
            if let [a] = found.as_mut_slice() {
                a.blob = Blob::Written(false);
            }
            return Ok(Step::Done(Answer::Assertions(found)));
        }
        let mut tag = [0; 32];
        if let Some(token) = &self.token {
            let msg = [
                &[0xff; 32][..],
                &[CTAP_LARGE_BLOBS, 0, 0, 0, 0, 0],
                &sha256(&array),
            ]
            .concat();
            pinproto::authenticate(PROTO, token.expose(), &msg, &mut tag)
                .map_err(|_| malformed("blob authentication"))?;
        }
        self.stage = Stage::Written(found);
        encode(CTAP_LARGE_BLOBS, |e| {
            e.map(if self.token.is_some() { 5 } else { 3 })?
                .u8(2)?
                .bytes(&array)?
                .u8(3)?
                .u8(0)?
                .u8(4)?
                .u64(array.len() as u64)?;
            if self.token.is_some() {
                e.u8(5)?.bytes(&tag)?.u8(6)?.u8(PROTO_ID)?;
            }
            Ok(())
        })
        .map(Step::Send)
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "a test fixture is its own bound and a panic reports failure"
)]
#[path = "extensions_tests.rs"]
mod tests;
