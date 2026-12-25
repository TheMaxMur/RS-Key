// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! draft-ietf-jose-pq-composite-sigs-07, tables 5 and 6.

use crate::{Rng, consts::*, ec::CredKey};
use cfbk_secret::Secret;

pub struct Suite {
    pub alg: i64,
    pub slot: u8,
    pub(crate) pq: u8,
    ec: u8,
    label: &'static [u8],
}

pub const SUITES: [Suite; 5] = [
    Suite {
        alg: -57,
        slot: 0x32,
        pq: CURVE_MLDSA87,
        ec: CURVE_P384,
        label: b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
    },
    Suite {
        alg: -56,
        slot: 0x31,
        pq: CURVE_MLDSA65,
        ec: CURVE_P384,
        label: b"COMPSIG-MLDSA65-ECDSA-P384-SHA512",
    },
    Suite {
        alg: -55,
        slot: 0x30,
        pq: CURVE_MLDSA65,
        ec: CURVE_P256,
        label: b"COMPSIG-MLDSA65-ECDSA-P256-SHA512",
    },
    Suite {
        alg: -54,
        slot: 0x2f,
        pq: CURVE_MLDSA44,
        ec: CURVE_P256,
        label: b"COMPSIG-MLDSA44-ECDSA-P256-SHA256",
    },
    Suite {
        alg: -58,
        slot: 0x33,
        pq: CURVE_MLDSA44,
        ec: CURVE_ED25519,
        label: b"COMPSIG-MLDSA44-Ed25519-SHA512",
    },
];

pub fn lookup(slot: i64) -> Option<&'static Suite> {
    SUITES.iter().find(|s| i64::from(s.slot) == slot)
}

const DOMAIN: &[u8] = b"CompositeAlgorithmSignatures2025";
// Domain, longest suite label, empty context length and SHA-512 digest.
const MAX_REPRESENTATIVE: usize = DOMAIN.len() + 33 + 1 + 64;

pub const MAX_TRAD_SIG: usize = 104;
impl Suite {
    // Budget the largest DER signature so a retry never depends on scalar padding.
    pub(crate) fn signature_capacity(&self) -> usize {
        let pq = match self.pq {
            CURVE_MLDSA44 => cfbk_crypto::MLDSA44_SIG_LEN,
            CURVE_MLDSA65 => cfbk_crypto::MLDSA65_SIG_LEN,
            _ => cfbk_crypto::MLDSA87_SIG_LEN,
        };
        pq + match self.ec {
            CURVE_ED25519 => 64,
            CURVE_P256 => crate::ec::MAX_DER_SIG,
            _ => MAX_TRAD_SIG,
        }
    }
}

pub const MAX_PUBLIC: usize = cfbk_crypto::MLDSA87_PK_LEN + 97;

pub struct Key {
    pub suite: &'static Suite,
    master: Secret<[u8; 64]>,
}

impl Key {
    pub fn derive(suite: &'static Suite, raw: &[u8]) -> Option<Self> {
        let master = Secret::new(cfbk_crypto::hmac_sha512(
            raw.get(..crate::ec::RATCHET_LEN)?,
            suite.label,
        ));
        Some(Self { suite, master })
    }
    fn components(&self) -> Option<(CredKey, CredKey)> {
        let pq = Secret::new(cfbk_crypto::hmac_sha512(self.master.expose(), b"ML-DSA"));
        let ec = Secret::new(cfbk_crypto::hmac_sha512(
            self.master.expose(),
            b"traditional",
        ));
        Some((
            CredKey::from_raw(self.suite.pq.into(), pq.expose())?,
            CredKey::from_raw(self.suite.ec.into(), ec.expose())?,
        ))
    }
    pub fn public(&self, out: &mut [u8]) -> Option<usize> {
        let (pq, ec) = self.components()?;
        fn put(out: &mut [u8], pk: &[u8]) -> Option<usize> {
            out.get_mut(..pk.len())?.copy_from_slice(pk);
            Some(pk.len())
        }
        let n = match &pq {
            CredKey::MlDsa44(k) => put(out, &k.public_key()),
            CredKey::MlDsa65(k) => put(out, &k.public_key()),
            CredKey::MlDsa87(k) => put(out, &k.public_key()),
            _ => None,
        }?;
        Some(n + ec.public_point(out.get_mut(n..)?)?)
    }
    pub fn sign(&self, msg: &[u8], rng: &mut impl Rng, out: &mut [u8]) -> Option<usize> {
        let (pq, ec) = self.components()?;
        let label = self.suite.label;
        // RFC 10073: empty application context, suite label as FIPS 204 context.
        use minicbor::encode::Write;
        let mut buf = [0; MAX_REPRESENTATIVE];
        let mut dst = &mut buf[..];
        dst.write_all(DOMAIN).ok()?;
        dst.write_all(label).ok()?;
        dst.write_all(&[0]).ok()?;
        if self.suite.pq == CURVE_MLDSA44 && self.suite.ec == CURVE_P256 {
            dst.write_all(&cfbk_crypto::sha256(msg)).ok()?;
        } else {
            dst.write_all(&cfbk_crypto::sha512(msg)).ok()?;
        }
        let remaining = dst.len();
        let rep = buf.get(..buf.len() - remaining)?;
        let mut rnd = Secret::<[u8; 32]>::zeroed();
        rng.fill(rnd.expose_mut());
        let n = match &pq {
            CredKey::MlDsa44(k) => k.sign_with_context(rep, label, rnd.expose(), out),
            CredKey::MlDsa65(k) => k.sign_with_context(rep, label, rnd.expose(), out),
            CredKey::MlDsa87(k) => k.sign_with_context(rep, label, rnd.expose(), out),
            _ => return None,
        }
        .ok()?;
        let mut sig = [0; MAX_TRAD_SIG];
        let len = ec.sign(rep, rng, &mut sig);
        if len == 0 {
            return None;
        }
        out.get_mut(n..n + len)?.copy_from_slice(sig.get(..len)?);
        Some(n + len)
    }
}

#[cfg(test)]
#[path = "composite_tests.rs"]
mod tests;
