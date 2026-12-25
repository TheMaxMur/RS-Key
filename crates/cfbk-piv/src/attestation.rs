// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! F9 is never a general-purpose key. Its authenticated head and key commit
//! together, independently of the public certificate in 5FFF01.

use crate::files::*;
use crate::{MAX_OBJECT, RsaRng, ec_sw, keygen, objects, rsa_sw, seal, x509};
use cfbk_crypto::Device;
use cfbk_ec::{Curve, PrivKey};
use cfbk_fs::{Fs, Storage};
use cfbk_rsa::{RsaKey, crt};
use cfbk_sdk::{Rng, Sw};
use cfbk_secret::Secret;

// Neither a legacy curve id nor the 70 tag of a legacy certificate.
const PROVISIONED: u8 = 0xf9;
pub(crate) const HEADER: usize = 5;
pub(crate) const RECORD: usize = MAX_OBJECT + 1;

pub(crate) fn supported(algo: u8) -> bool {
    matches!(
        algo,
        ALGO_ECCP256 | ALGO_ECCP384 | ALGO_RSA2048 | ALGO_RSA3072 | ALGO_RSA4096
    )
}

pub(crate) enum Key<'a> {
    Ec(&'a PrivKey),
    Rsa(&'a RsaKey),
}

pub(crate) fn store<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    key: Key,
    policy: [u8; 2],
    origin: u8,
) -> Result<(), Sw> {
    let mut plain = Secret::<[u8; seal::MAX_PLAIN]>::zeroed();
    let (header, bytes) = plain.expose_mut().split_at_mut(HEADER);
    let (algo, n) = match key {
        Key::Ec(key) => {
            let algo = match key.curve() {
                Curve::P256 => ALGO_ECCP256,
                Curve::P384 => ALGO_ECCP384,
                _ => return Err(Sw::WRONG_DATA),
            };
            let scalar = key.scalar();
            bytes
                .get_mut(..scalar.len())
                .ok_or(Sw::EXEC_ERROR)?
                .copy_from_slice(scalar);
            (algo, scalar.len())
        }
        Key::Rsa(key) => {
            let algo = keygen::rsa_algo_from_size(key.size())
                .filter(|&a| supported(a))
                .ok_or(Sw::WRONG_DATA)?;
            (algo, crt::crt_plaintext(key, bytes).map_err(rsa_sw)?)
        }
    };
    header.copy_from_slice(&[PROVISIONED, algo, policy[0], policy[1], origin]);
    // The old public cache is only a hint. A cut here still leaves its key usable.
    keygen::drop_slot_meta(fs, SLOT_ATTESTATION)?;
    seal::seal_put(
        dev,
        fs,
        rng,
        key_fid(SLOT_ATTESTATION),
        plain.expose().get(..HEADER + n).ok_or(Sw::EXEC_ERROR)?,
    )
}

pub(crate) struct Signer<'a> {
    pub head: [u8; 4],
    pub legacy: bool,
    bytes: &'a [u8],
}

pub(crate) fn load<'a, S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    plain: &'a mut Secret<[u8; seal::MAX_PLAIN]>,
) -> Result<Option<Signer<'a>>, Sw> {
    let mut blob = Secret::<[u8; seal::MAX_BLOB]>::zeroed();
    let Some(n) = fs
        .try_read_key(key_fid(SLOT_ATTESTATION), blob.expose_mut())
        .map_err(|_| Sw::MEMORY_FAILURE)?
    else {
        return Ok(None);
    };
    let n = seal::unseal_blob(dev, &mut blob, n, plain)?;
    let data = plain.expose().get(..n).ok_or(Sw::MEMORY_FAILURE)?;
    let signer = match data {
        [PROVISIONED, algo, pin, touch, origin, bytes @ ..]
            if supported(*algo)
                && matches!(*origin, ORIGIN_GENERATED | ORIGIN_IMPORTED)
                && keygen::resolved_policies(SLOT_ATTESTATION, Some(*pin), Some(*touch))
                    .is_ok() =>
        {
            let expected = keygen::rsa_size_from_algo(*algo)
                .map_or_else(|| keygen::nist_field_len(*algo), |size| 5 * (size / 2));
            if bytes.len() != expected {
                return Err(Sw::MEMORY_FAILURE);
            }
            Signer {
                head: [*algo, *pin, *touch, *origin],
                legacy: false,
                bytes,
            }
        }
        [curve, bytes @ ..] if *curve == Curve::P384.id() && bytes.len() == 48 => Signer {
            head: [
                ALGO_ECCP384,
                ATTESTATION_PIN_POLICY,
                TOUCHPOLICY_NEVER,
                ORIGIN_GENERATED,
            ],
            legacy: true,
            bytes,
        },
        _ => return Err(Sw::MEMORY_FAILURE),
    };
    Ok(Some(signer))
}

impl Signer<'_> {
    pub fn ec(&self) -> Result<PrivKey, Sw> {
        let curve = keygen::curve_for_algo(self.head[0]).ok_or(Sw::MEMORY_FAILURE)?;
        PrivKey::from_scalar(curve, self.bytes).ok_or(Sw::MEMORY_FAILURE)
    }

    pub fn rsa(&self) -> bool {
        keygen::rsa_size_from_algo(self.head[0]).is_some()
    }

    pub fn public(&self, out: &mut [u8]) -> Result<usize, Sw> {
        if let Some(size) = keygen::rsa_size_from_algo(self.head[0]) {
            let (p, q) = self
                .bytes
                .get(..size)
                .ok_or(Sw::MEMORY_FAILURE)?
                .split_at(size / 2);
            cfbk_rsa::modulus_be(p, q, out).map_err(rsa_sw)
        } else {
            self.ec()?.public_point(out).map_err(ec_sw)
        }
    }

    pub fn sign(&self, digest: &[u8; 32], rng: &mut dyn Rng, out: &mut [u8]) -> Result<usize, Sw> {
        if self.rsa() {
            let key = crt::crt_from_plain(self.bytes).map_err(rsa_sw)?;
            // RFC 8017 §9.2, SHA-256 DigestInfo.
            const PREFIX: [u8; 19] = [
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ];
            let mut di = [0; PREFIX.len() + 32];
            let (prefix, hash) = di.split_at_mut(PREFIX.len());
            prefix.copy_from_slice(&PREFIX);
            hash.copy_from_slice(digest);
            cfbk_rsa::pkcs1v15::rsa_sign_crt(&key, &di, &mut RsaRng(rng), out).map_err(rsa_sw)
        } else {
            let mut raw = [0; cfbk_ec::MAX_EC_SIG];
            let n = self.ec()?.sign(digest, &mut raw).map_err(ec_sw)?;
            x509::ecdsa_sig_der(raw.get(..n).ok_or(Sw::EXEC_ERROR)?, out)
        }
    }
}

pub(crate) fn put<S: Storage>(fs: &mut Fs<S>, object: &[u8]) -> Sw {
    if object.len() > MAX_OBJECT {
        return Sw::WRONG_LENGTH;
    }
    if !object.is_empty() && x509::issuer(object).is_none() {
        return Sw::WRONG_DATA;
    }
    // An explicit deletion also survives SELECT. Absence means unfinished first use.
    let mut record = [0; RECORD];
    record[0] = PROVISIONED;
    let Some(data) = record.get_mut(..=object.len()) else {
        return Sw::WRONG_LENGTH;
    };
    let Some(body) = data.get_mut(1..) else {
        return Sw::EXEC_ERROR;
    };
    body.copy_from_slice(object);
    match fs.put(EF_ATTESTATION_CERT, data) {
        Ok(()) => Sw::OK,
        Err(e) => objects::put_sw(e),
    }
}

pub(crate) fn read<'a, S: Storage>(
    fs: &mut Fs<S>,
    buf: &'a mut [u8],
) -> Result<(bool, &'a [u8]), Sw> {
    let n = fs
        .try_read(EF_ATTESTATION_CERT, buf)
        .map_err(|_| Sw::MEMORY_FAILURE)?
        .unwrap_or(0);
    let record = buf.get(..n).ok_or(Sw::MEMORY_FAILURE)?;
    Ok(match record.strip_prefix(&[PROVISIONED]) {
        Some(body) => (true, body),
        None => (false, record),
    })
}
