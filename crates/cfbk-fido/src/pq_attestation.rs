// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Provisioning and use of an ML-DSA-44 enterprise signer. The complete leaf and
//! the choice of sealed seed slot are published together in one flash record.

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use crate::{
    Ctx, Rng,
    consts::*,
    ec::CredKey,
    error::{CtapError, CtapResult},
    seed,
};
use cfbk_crypto::{MLDSA44_PK_LEN, MLDSA44_SIG_LEN, sha256};
use cfbk_fs::{Fs, KeyFid, Storage};
use cfbk_secret::Secret;

#[path = "pq_leaf.rs"]
mod leaf;

const VERSION: u8 = 1;
const HEADER: usize = 2 + 32;
pub(crate) const RECORD: usize = cfbk_fs::MAX_VALUE_BYTES;
pub(crate) const FIRST: usize = 2048;
pub(crate) const LAST: usize = RECORD - HEADER - FIRST;
const TIMEOUT_MS: u64 = 120_000;
const PROOF: &[u8] = b"\x52\x53\x2d\x4b\x65\x79 ML-DSA-44 enrollment v1\0";

pub(crate) struct Upload {
    channel: u32,
    started: u64,
    hash: [u8; 32],
}

#[derive(Clone, Copy)]
enum Slot {
    A,
    B,
}

impl Slot {
    fn key(self) -> KeyFid {
        match self {
            Self::A => EF_PQ_ATT_A,
            Self::B => EF_PQ_ATT_B,
        }
    }
    fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
    fn byte(self) -> u8 {
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }
}

fn read<S: Storage>(fs: &mut Fs<S>, record: &mut [u8]) -> Result<Option<(Slot, usize)>, CtapError> {
    let Some(n) = fs
        .try_read(EF_PQ_ATT_CERT, record)
        .map_err(|_| CtapError::Other)?
    else {
        return Ok(None);
    };
    let (digest, payload) = record
        .get(..n)
        .and_then(|v| v.split_at_checked(32))
        .ok_or(CtapError::Other)?;
    if sha256(payload) != digest {
        return Err(CtapError::Other);
    }
    let [VERSION, id, _der @ ..] = payload else {
        return Err(CtapError::Other);
    };
    let slot = match id {
        0 => Slot::A,
        1 => Slot::B,
        _ => return Err(CtapError::Other),
    };
    Ok(Some((slot, n)))
}

fn inactive<S: Storage>(fs: &mut Fs<S>, scratch: &mut [u8]) -> Result<Slot, CtapError> {
    Ok(read(fs, scratch)?.map_or(Slot::A, |(s, _)| s.other()))
}

fn derive(secret: &mut Secret<[u8; 32]>) -> Result<CredKey, CtapError> {
    let key = CredKey::from_raw(i64::from(CURVE_MLDSA44), secret.expose());
    secret.wipe();
    key.ok_or(CtapError::Other)
}

fn public(key: &CredKey) -> Result<[u8; MLDSA44_PK_LEN], CtapError> {
    let CredKey::MlDsa44(signer) = key else {
        return Err(CtapError::Other);
    };
    Ok(signer.public_key())
}

fn matched<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    slot: Slot,
    der: &[u8],
) -> Result<CredKey, CtapError> {
    let pk = leaf::subject_key(der).ok_or(CtapError::InvalidParameter)?;
    let mut secret = seed::try_get_sealed32(&ctx.dev, ctx.fs, slot.key())
        .map_err(|_| CtapError::Other)?
        .ok_or(CtapError::NotAllowed)?;
    let key = derive(&mut secret)?;
    if public(&key)? != pk {
        return Err(CtapError::InvalidParameter);
    }
    Ok(key)
}

#[inline(never)]
pub(crate) fn generate<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    challenge: &[u8],
    out: &mut [u8],
) -> CtapResult {
    let challenge: &[u8; 32] = challenge
        .try_into()
        .map_err(|_| CtapError::InvalidParameter)?;
    ctx.state.pq_upload = None;
    let slot = inactive(
        ctx.fs,
        out.get_mut(..RECORD).ok_or(CtapError::LimitExceeded)?,
    )?;
    let mut secret = Secret::<[u8; 32]>::zeroed();
    ctx.rng.fill(secret.expose_mut());
    seed::put_sealed32(&ctx.dev, ctx.fs, slot.key(), secret.expose(), None)
        .map_err(|_| CtapError::Other)?;
    let key = derive(&mut secret)?;
    let pk = public(&key)?;
    let mut msg = [0u8; PROOF.len() + 64];
    let (prefix, tail) = msg
        .split_at_mut_checked(PROOF.len())
        .ok_or(CtapError::Other)?;
    prefix.copy_from_slice(PROOF);
    let (nonce, hash) = tail.split_at_mut_checked(32).ok_or(CtapError::Other)?;
    nonce.copy_from_slice(challenge);
    hash.copy_from_slice(&sha256(&pk));
    let mut sig = [0; MLDSA44_SIG_LEN];
    if key.sign(&msg, ctx.rng, &mut sig) != sig.len() {
        return Err(CtapError::Other);
    }
    let mut e = minicbor::Encoder::new(minicbor::encode::write::Cursor::new(out));
    e.map(2)
        .and_then(|e| e.u8(1)?.bytes(&pk)?.u8(2)?.bytes(&sig))
        .map_err(|_| CtapError::Other)?;
    Ok(e.writer().position())
}

pub(crate) fn stage<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    digest: &[u8],
    prefix: &[u8],
) -> CtapResult {
    let hash = digest.try_into().map_err(|_| CtapError::InvalidParameter)?;
    if prefix.len() != FIRST {
        return Err(CtapError::InvalidParameter);
    }
    ctx.state.pq_upload = None;
    ctx.fs
        .put(EF_PQ_ATT_STAGE, prefix)
        .map_err(|_| CtapError::Other)?;
    ctx.state.pq_upload = Some(Upload {
        channel: ctx.state.channel,
        started: ctx.now_ms,
        hash,
    });
    Ok(0)
}

#[inline(never)]
pub(crate) fn install<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    digest: &[u8],
    suffix: &[u8],
    scratch: &mut [u8],
) -> CtapResult {
    let upload = ctx.state.pq_upload.take().ok_or(CtapError::NotAllowed)?;
    if upload.channel != ctx.state.channel
        || upload.hash != digest
        || ctx.now_ms.wrapping_sub(upload.started) > TIMEOUT_MS
    {
        return Err(CtapError::NotAllowed);
    }
    if suffix.is_empty() || suffix.len() > LAST {
        return Err(CtapError::InvalidParameter);
    }
    let data = scratch.get_mut(..RECORD).ok_or(CtapError::LimitExceeded)?;
    let slot = inactive(ctx.fs, data)?;
    let n = HEADER + FIRST + suffix.len();
    let record = data.get_mut(..n).ok_or(CtapError::Other)?;
    let (hash, payload) = record.split_at_mut_checked(32).ok_or(CtapError::Other)?;
    let [version, id, der @ ..] = payload else {
        return Err(CtapError::Other);
    };
    *version = VERSION;
    *id = slot.byte();
    let (prefix, tail) = der.split_at_mut_checked(FIRST).ok_or(CtapError::Other)?;
    if ctx
        .fs
        .try_read(EF_PQ_ATT_STAGE, prefix)
        .map_err(|_| CtapError::Other)?
        != Some(FIRST)
    {
        return Err(CtapError::Other);
    }
    tail.copy_from_slice(suffix);
    if sha256(der) != upload.hash {
        return Err(CtapError::InvalidParameter);
    }
    matched(ctx, slot, der)?;
    hash.copy_from_slice(&sha256(payload));
    ctx.fs
        .force_delete(EF_PQ_ATT_STAGE)
        .map_err(|_| CtapError::Other)?;
    ctx.fs
        .put(EF_PQ_ATT_CERT, record)
        .map_err(|_| CtapError::Other)?;
    crate::journal::append(ctx, crate::journal::EV_ATT_IMPORT, 0, &[]);
    ctx.fs
        .force_delete(slot.other().key().get())
        .map_err(|_| CtapError::Other)?;
    Ok(0)
}

pub(crate) fn clear<S: Storage, R: Rng>(ctx: &mut Ctx<S, R>) -> CtapResult {
    ctx.state.pq_upload = None;
    for fid in PQ_ATT_RECORDS {
        ctx.fs.force_delete(fid).map_err(|_| CtapError::Other)?;
    }
    crate::journal::append(ctx, crate::journal::EV_ATT_CLEAR, 0, &[]);
    Ok(0)
}

#[inline(never)]
pub(crate) fn attest<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    signed: &[u8],
    chain: &mut [u8],
    sig: &mut [u8],
) -> Result<(usize, usize, u8), CtapError> {
    let (slot, n) = read(ctx.fs, chain)?.ok_or(CtapError::NotAllowed)?;
    let der = chain.get(HEADER..n).ok_or(CtapError::Other)?;
    let key = matched(ctx, slot, der).map_err(|_| CtapError::Other)?;
    let len = u16::try_from(der.len()).map_err(|_| CtapError::Other)?;
    if key.sign(signed, ctx.rng, sig) != MLDSA44_SIG_LEN {
        return Err(CtapError::Other);
    }
    chain.copy_within(HEADER..n, 3);
    let [count, lo, hi, ..] = chain else {
        return Err(CtapError::Other);
    };
    *count = 1;
    [*lo, *hi] = len.to_le_bytes();
    Ok((MLDSA44_SIG_LEN, 3 + usize::from(len), 1))
}
