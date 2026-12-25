// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! The EC private key both card applets hold, and its three operations: ECDSA /
//! EdDSA signing, public-point derivation, and ECDH agreement.
//!
//! [`PrivKey`] holds only the raw scalar (or the Ed25519 seed), left-padded to
//! the field width, and rebuilds the RustCrypto key for each operation — so the
//! sealed blob an applet writes is `[curve_id] ‖ scalar` and nothing else. That
//! blob format is what makes this shared rather than applet-owned: `cfbk-openpgp`
//! seals it under the PIN-wrapped DEK and `cfbk-piv` under its kbase-rooted key,
//! but both read back the same bytes into the same type.
//!
//! Nothing here names a status word or a filesystem: the applets own the APDU
//! framing and the seal I/O, and map [`EcError`] at their edge.

use cfbk_secret::Secret;
use zeroize::Zeroize;

use p256::elliptic_curve::sec1::{FromSec1Point, ModulusSize, Sec1Point, Tag, ToSec1Point};
use p256::elliptic_curve::{AffinePoint, CurveArithmetic, FieldBytesSize, PublicKey};

use crate::{Curve, EcError, Rng};

/// Largest raw ECDSA signature: P-521 `r ‖ s` = 2×66 bytes.
pub const MAX_EC_SIG: usize = 132;
/// Largest EC public point: P-521 uncompressed `04 ‖ x ‖ y` = 1 + 2×66 bytes.
pub const MAX_EC_POINT: usize = 133;

/// A reconstructed EC private key, holding the raw (left-padded) scalar / seed.
/// Reconstructs the RustCrypto key on demand for each operation, then drops it.
pub enum PrivKey {
    P256([u8; 32]),
    P384([u8; 48]),
    P521([u8; 66]),
    K256([u8; 32]),
    Bp256([u8; 32]),
    Bp384([u8; 48]),
    Ed25519([u8; 32]),
    /// Curve25519 ECDH: the imported scalar as a big-endian MPI (reversed to the
    /// little-endian RFC 7748 form only at agreement time).
    X25519([u8; 32]),
}

impl Drop for PrivKey {
    #[expect(
        clippy::disallowed_methods,
        reason = "a PrivKey's drop is its wipe, as a Secret's is"
    )]
    fn drop(&mut self) {
        match self {
            PrivKey::P256(s) | PrivKey::K256(s) | PrivKey::Ed25519(s) | PrivKey::X25519(s) => {
                s.zeroize()
            }
            PrivKey::Bp256(s) => s.zeroize(),
            PrivKey::P384(s) | PrivKey::Bp384(s) => s.zeroize(),
            PrivKey::P521(s) => s.zeroize(),
        }
        #[cfg(test)]
        tests::observe_drop(self.scalar());
    }
}

/// Left-pad `s` into an `N`-byte big-endian buffer (OpenPGP MPIs drop leading
/// zeros, so a scalar may arrive shorter than the field width). `None` if `s`
/// is longer than `N`.
fn pad<const N: usize>(s: &[u8]) -> Option<[u8; N]> {
    if s.len() > N {
        return None;
    }
    let mut b = [0u8; N];
    b[N - s.len()..].copy_from_slice(s);
    Some(b)
}

impl PrivKey {
    /// Build the key for `curve` from the imported `scalar` (the private key
    /// material; for Ed25519 it is the 32-byte seed).
    pub fn from_scalar(curve: Curve, scalar: &[u8]) -> Option<Self> {
        Some(match curve {
            Curve::P256 => PrivKey::P256(pad::<32>(scalar)?),
            Curve::P384 => PrivKey::P384(pad::<48>(scalar)?),
            Curve::P521 => PrivKey::P521(pad::<66>(scalar)?),
            Curve::K256 => PrivKey::K256(pad::<32>(scalar)?),
            Curve::Bp256 => PrivKey::Bp256(pad::<32>(scalar)?),
            Curve::Bp384 => PrivKey::Bp384(pad::<48>(scalar)?),
            Curve::Ed25519 => PrivKey::Ed25519(pad::<32>(scalar)?),
            Curve::X25519 => PrivKey::X25519(pad::<32>(scalar)?),
        })
    }

    /// Generate a fresh key for `curve` from the TRNG. The Weierstrass scalars
    /// use the RustCrypto uniform sampler; Ed25519/X25519 keys are 32 random
    /// bytes (the seed / clamped scalar), stored big-endian like an import.
    pub fn generate(curve: Curve, rng: &mut dyn Rng) -> Option<Self> {
        // Each `to_bytes()` scalar copy is bound and wiped after `from_scalar`
        // clones it (the `SecretKey` itself zeroizes on drop).
        match curve {
            Curve::P256 => {
                let mut b = Secret::<[u8; 32]>::zeroed();
                loop {
                    rng.fill(b.expose_mut());
                    if p256::SecretKey::from_bytes(&p256::FieldBytes::from(*b.expose())).is_ok() {
                        break;
                    }
                }
                let k = Self::from_scalar(curve, b.expose());
                b.wipe();
                k
            }
            Curve::P384 => {
                let mut b = Secret::<[u8; 48]>::zeroed();
                loop {
                    rng.fill(b.expose_mut());
                    if p384::SecretKey::from_bytes(&p384::FieldBytes::from(*b.expose())).is_ok() {
                        break;
                    }
                }
                let k = Self::from_scalar(curve, b.expose());
                b.wipe();
                k
            }
            Curve::P521 => {
                let mut b = Secret::<[u8; 66]>::zeroed();
                loop {
                    rng.fill(b.expose_mut());
                    b.expose_mut()[0] &= 0x01; // a P-521 scalar is 521 bits: keep only the top bit
                    if p521::SecretKey::from_bytes(&p521::FieldBytes::from(*b.expose())).is_ok() {
                        break;
                    }
                }
                let k = Self::from_scalar(curve, b.expose());
                b.wipe();
                k
            }
            Curve::K256 => {
                let mut b = Secret::<[u8; 32]>::zeroed();
                loop {
                    rng.fill(b.expose_mut());
                    if k256::SecretKey::from_bytes(&k256::FieldBytes::from(*b.expose())).is_ok() {
                        break;
                    }
                }
                let k = Self::from_scalar(curve, b.expose());
                b.wipe();
                k
            }
            // 0.14 `SecretKey::random` wants a rand_core 0.10 rng our `Rng` can't
            // supply; reject-sample raw bytes instead (`from_bytes` validates [1,n)).
            Curve::Bp256 => {
                let mut b = Secret::<[u8; 32]>::zeroed();
                loop {
                    rng.fill(b.expose_mut());
                    if bp256::r1::SecretKey::from_bytes(&bp256::r1::FieldBytes::from(*b.expose()))
                        .is_ok()
                    {
                        break;
                    }
                }
                let k = Self::from_scalar(curve, b.expose());
                b.wipe();
                k
            }
            Curve::Bp384 => {
                let mut b = Secret::<[u8; 48]>::zeroed();
                loop {
                    rng.fill(b.expose_mut());
                    if bp384::r1::SecretKey::from_bytes(&bp384::r1::FieldBytes::from(*b.expose()))
                        .is_ok()
                    {
                        break;
                    }
                }
                let k = Self::from_scalar(curve, b.expose());
                b.wipe();
                k
            }
            Curve::Ed25519 | Curve::X25519 => {
                let mut s = Secret::<[u8; 32]>::zeroed();
                rng.fill(s.expose_mut());
                let k = Self::from_scalar(curve, s.expose());
                s.wipe();
                k
            }
        }
    }

    /// The key's curve. Public for the PIV applet, which reuses [`PrivKey`] with
    /// its own sealing format.
    pub fn curve(&self) -> Curve {
        match self {
            PrivKey::P256(_) => Curve::P256,
            PrivKey::P384(_) => Curve::P384,
            PrivKey::P521(_) => Curve::P521,
            PrivKey::K256(_) => Curve::K256,
            PrivKey::Bp256(_) => Curve::Bp256,
            PrivKey::Bp384(_) => Curve::Bp384,
            PrivKey::Ed25519(_) => Curve::Ed25519,
            PrivKey::X25519(_) => Curve::X25519,
        }
    }

    /// The raw private scalar / seed. Public for the PIV applet's own sealing
    /// format; treat as key material.
    pub fn scalar(&self) -> &[u8] {
        match self {
            PrivKey::P256(s)
            | PrivKey::K256(s)
            | PrivKey::Bp256(s)
            | PrivKey::Ed25519(s)
            | PrivKey::X25519(s) => s,
            PrivKey::P384(s) | PrivKey::Bp384(s) => s,
            PrivKey::P521(s) => s,
        }
    }

    /// Sign `prehash` (the message digest gpg sends for ECDSA, or the raw message
    /// for EdDSA) into `out` as raw `r ‖ s` (or the 64-byte EdDSA signature);
    /// returns the length. Every curve here signs deterministically (RFC 6979;
    /// 0.14's p521 gained a deterministic signer), so this takes no randomness.
    pub fn sign(&self, prehash: &[u8], out: &mut [u8]) -> Result<usize, EcError> {
        if prehash.is_empty() && matches!(self, Self::P521(_) | Self::Bp256(_) | Self::Bp384(_)) {
            return Err(EcError::Failed);
        }
        fn put(b: &[u8], out: &mut [u8]) -> usize {
            out[..b.len()].copy_from_slice(b);
            b.len()
        }
        match self {
            // NIST/secp curves sign through the shared fixed-base comb (k·G) —
            // byte-identical to the crate's `sign_prehash`, but without the wasted
            // public-key derivation the generic `SigningKey` did on every signature.
            PrivKey::P256(s) => {
                use p256::elliptic_curve::PrimeField;
                let d = Secret::new(
                    Option::<p256::Scalar>::from(p256::Scalar::from_repr(p256::FieldBytes::from(
                        *s,
                    )))
                    .ok_or(EcError::Failed)?,
                );
                let nz = Secret::new(
                    Option::<p256::NonZeroScalar>::from(p256::NonZeroScalar::new(*d.expose()))
                        .ok_or(EcError::Failed)?,
                );
                let sig = crate::sign_p256(nz.expose(), prehash).ok_or(EcError::Failed)?;
                Ok(put(sig.to_bytes().as_slice(), out))
            }
            PrivKey::P384(s) => {
                use p384::elliptic_curve::PrimeField;
                let d = Secret::new(
                    Option::<p384::Scalar>::from(p384::Scalar::from_repr(p384::FieldBytes::from(
                        *s,
                    )))
                    .ok_or(EcError::Failed)?,
                );
                let nz = Secret::new(
                    Option::<p384::NonZeroScalar>::from(p384::NonZeroScalar::new(*d.expose()))
                        .ok_or(EcError::Failed)?,
                );
                let sig = crate::sign_p384(nz.expose(), prehash).ok_or(EcError::Failed)?;
                Ok(put(sig.to_bytes().as_slice(), out))
            }
            PrivKey::K256(s) => {
                use k256::elliptic_curve::PrimeField;
                let d = Secret::new(
                    Option::<k256::Scalar>::from(k256::Scalar::from_repr(k256::FieldBytes::from(
                        *s,
                    )))
                    .ok_or(EcError::Failed)?,
                );
                let nz = Secret::new(
                    Option::<k256::NonZeroScalar>::from(k256::NonZeroScalar::new(*d.expose()))
                        .ok_or(EcError::Failed)?,
                );
                let sig = crate::sign_k256(nz.expose(), prehash).ok_or(EcError::Failed)?;
                Ok(put(sig.to_bytes().as_slice(), out))
            }
            PrivKey::P521(s) => sign_p521(s, prehash, out),
            PrivKey::Bp256(s) => sign_bp256(s, prehash, out),
            PrivKey::Bp384(s) => sign_bp384(s, prehash, out),
            PrivKey::Ed25519(seed) => {
                use ed25519_dalek::Signer;
                let k = ed25519_dalek::SigningKey::from_bytes(seed);
                let sig = k.sign(prehash);
                Ok(put(&sig.to_bytes(), out))
            }
            PrivKey::X25519(_) => Err(EcError::Unsupported), // ECDH-only, never signs
        }
    }

    /// The public point for the public-key DO: uncompressed `04 ‖ x ‖ y` for the
    /// Weierstrass curves, the 32-byte compressed point for Ed25519, the 32-byte
    /// little-endian u-coordinate for X25519. Returns the length written to `out`.
    pub fn public_point(&self, out: &mut [u8]) -> Result<usize, EcError> {
        fn put(b: &[u8], out: &mut [u8]) -> usize {
            out[..b.len()].copy_from_slice(b);
            b.len()
        }
        match self {
            // Public-key derivation `d·G` is fixed-base — the shared comb (identical
            // point to the crate's `verifying_key`, several× faster on Cortex-M33).
            PrivKey::P256(s) => {
                use p256::elliptic_curve::PrimeField;
                use p256::elliptic_curve::sec1::ToSec1Point;
                let d = Secret::new(
                    Option::<p256::Scalar>::from(p256::Scalar::from_repr(p256::FieldBytes::from(
                        *s,
                    )))
                    .ok_or(EcError::Failed)?,
                );
                let nz = Secret::new(
                    Option::<p256::NonZeroScalar>::from(p256::NonZeroScalar::new(*d.expose()))
                        .ok_or(EcError::Failed)?,
                );
                let pt = crate::comb_mul_p256(nz.expose())
                    .to_affine()
                    .to_sec1_point(false);
                Ok(put(pt.as_bytes(), out))
            }
            PrivKey::P384(s) => {
                use p384::elliptic_curve::PrimeField;
                use p384::elliptic_curve::sec1::ToSec1Point;
                let d = Secret::new(
                    Option::<p384::Scalar>::from(p384::Scalar::from_repr(p384::FieldBytes::from(
                        *s,
                    )))
                    .ok_or(EcError::Failed)?,
                );
                let nz = Secret::new(
                    Option::<p384::NonZeroScalar>::from(p384::NonZeroScalar::new(*d.expose()))
                        .ok_or(EcError::Failed)?,
                );
                let pt = crate::comb_mul_p384(nz.expose())
                    .to_affine()
                    .to_sec1_point(false);
                Ok(put(pt.as_bytes(), out))
            }
            PrivKey::K256(s) => {
                use k256::elliptic_curve::PrimeField;
                use k256::elliptic_curve::sec1::ToSec1Point;
                let d = Secret::new(
                    Option::<k256::Scalar>::from(k256::Scalar::from_repr(k256::FieldBytes::from(
                        *s,
                    )))
                    .ok_or(EcError::Failed)?,
                );
                let nz = Secret::new(
                    Option::<k256::NonZeroScalar>::from(k256::NonZeroScalar::new(*d.expose()))
                        .ok_or(EcError::Failed)?,
                );
                let pt = crate::comb_mul_k256(nz.expose())
                    .to_affine()
                    .to_sec1_point(false);
                Ok(put(pt.as_bytes(), out))
            }
            PrivKey::P521(s) => {
                use p521::elliptic_curve::PrimeField;
                use p521::elliptic_curve::sec1::ToSec1Point;
                let d = Secret::new(
                    Option::<p521::Scalar>::from(p521::Scalar::from_repr(p521::FieldBytes::from(
                        *s,
                    )))
                    .ok_or(EcError::Failed)?,
                );
                let nz = Secret::new(
                    Option::<p521::NonZeroScalar>::from(p521::NonZeroScalar::new(*d.expose()))
                        .ok_or(EcError::Failed)?,
                );
                let pt = crate::comb_mul_p521(nz.expose())
                    .to_affine()
                    .to_sec1_point(false);
                Ok(put(pt.as_bytes(), out))
            }
            PrivKey::Bp256(s) => pubkey_bp256(s, out),
            PrivKey::Bp384(s) => pubkey_bp384(s, out),
            PrivKey::Ed25519(seed) => {
                let k = ed25519_dalek::SigningKey::from_bytes(seed);
                Ok(put(&k.verifying_key().to_bytes(), out))
            }
            PrivKey::X25519(s) => {
                let mut le = Secret::new(*s);
                le.expose_mut().reverse();
                let pk = x25519_dalek::x25519(*le.expose(), x25519_dalek::X25519_BASEPOINT_BYTES);
                le.wipe();
                Ok(put(&pk, out))
            }
        }
    }

    /// ECDH: compute the shared secret with the peer's `peer_point`, writing it to
    /// `out` (the OpenPGP DECIPHER result). The Weierstrass curves (P-256/384/521,
    /// secp256k1) parse a SEC1 peer point and return the affine x-coordinate;
    /// X25519/Cv25519 (Montgomery, RFC 7748) is separate. Ed25519 is signing-only.
    pub fn ecdh(&self, peer_point: &[u8], out: &mut [u8]) -> Result<usize, EcError> {
        match self {
            PrivKey::P256(s) => ecdh_p256(s, peer_point, out),
            PrivKey::P384(s) => ecdh_p384(s, peer_point, out),
            PrivKey::P521(s) => ecdh_p521(s, peer_point, out),
            PrivKey::K256(s) => ecdh_k256(s, peer_point, out),
            PrivKey::Bp256(s) => ecdh_bp256(s, peer_point, out),
            PrivKey::Bp384(s) => ecdh_bp384(s, peer_point, out),
            PrivKey::X25519(s) => ecdh_x25519(s, peer_point, out),
            PrivKey::Ed25519(_) => Err(EcError::Unsupported),
        }
    }
}

/// A Weierstrass agreement's peer point, sorted as a YubiKey 5.8.0 sorts it: all but
/// an uncompressed `04 ‖ x ‖ y` (compressed, compact, identity, undecodable) is
/// [`EcError::BadPoint`]; a coordinate off the field or the curve, [`EcError::RejectedPoint`].
fn sec1_peer<C>(peer_point: &[u8]) -> Result<PublicKey<C>, EcError>
where
    C: CurveArithmetic,
    FieldBytesSize<C>: ModulusSize,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
{
    let ep = Sec1Point::<C>::from_bytes(peer_point).map_err(|_| EcError::BadPoint)?;
    if ep.tag() != Tag::Uncompressed {
        return Err(EcError::BadPoint);
    }
    Option::from(PublicKey::<C>::from_sec1_point(&ep)).ok_or(EcError::RejectedPoint)
}

// Keep the P-521 signing workspace out of the other curves' dispatch frame.
#[inline(never)]
fn sign_p521(s: &[u8; 66], prehash: &[u8], out: &mut [u8]) -> Result<usize, EcError> {
    let d = Secret::new({
        let key = p521::SecretKey::from_bytes(&p521::FieldBytes::from(*s))
            .map_err(|_| EcError::Failed)?;
        key.to_nonzero_scalar()
    });
    let sig = crate::sign_p521_deterministic::sign(d.expose(), prehash);
    let b = sig.to_bytes();
    out[..b.len()].copy_from_slice(b.as_slice());
    Ok(b.len())
}

/// P-256 ECDH: peer point parsed as a SEC1 uncompressed point, shared secret =
/// the affine x-coordinate.
// Keep peer decoding out of the other curves' dispatch frame.
#[inline(never)]
fn ecdh_p256(scalar: &[u8; 32], peer_point: &[u8], out: &mut [u8]) -> Result<usize, EcError> {
    let sk = p256::SecretKey::from_bytes(&p256::FieldBytes::from(*scalar))
        .map_err(|_| EcError::Failed)?;
    let peer = sec1_peer::<p256::NistP256>(peer_point)?;
    let shared = ecdh_p256_shared(&sk.to_nonzero_scalar(), peer.as_affine());
    let z = shared.raw_secret_bytes();
    out[..z.len()].copy_from_slice(z.as_slice());
    Ok(z.len())
}

// Give the TrustZone linker a small, independently placed multiplication loop.
#[inline(never)]
fn ecdh_p256_shared(
    scalar: &p256::NonZeroScalar,
    peer: &p256::AffinePoint,
) -> p256::ecdh::SharedSecret {
    p256::ecdh::diffie_hellman(scalar, peer)
}

/// P-384 ECDH — same SEC1 idiom as [`ecdh_p256`], 48-byte shared x-coordinate.
// Keep peer decoding out of the other curves' dispatch frame.
#[inline(never)]
fn ecdh_p384(scalar: &[u8; 48], peer_point: &[u8], out: &mut [u8]) -> Result<usize, EcError> {
    let sk = p384::SecretKey::from_bytes(&p384::FieldBytes::from(*scalar))
        .map_err(|_| EcError::Failed)?;
    let peer = sec1_peer::<p384::NistP384>(peer_point)?;
    let shared = crate::ecdh_p384::mul(&peer, &sk.to_nonzero_scalar())?;
    let z = Secret::new(p384::elliptic_curve::point::AffineCoordinates::x(
        shared.expose(),
    ));
    out[..z.expose().len()].copy_from_slice(z.expose().as_slice());
    Ok(z.expose().len())
}

/// P-521 ECDH — 66-byte shared x-coordinate.
// Keep its multiplication workspace out of the other curves' dispatch frame.
#[inline(never)]
fn ecdh_p521(scalar: &[u8; 66], peer_point: &[u8], out: &mut [u8]) -> Result<usize, EcError> {
    let sk = p521::SecretKey::from_bytes(&p521::FieldBytes::from(*scalar))
        .map_err(|_| EcError::Failed)?;
    let peer = sec1_peer::<p521::NistP521>(peer_point)?;
    let d = Secret::new(sk.to_nonzero_scalar());
    let shared = crate::ecdh_p521::mul(&peer, d.expose())?;
    let z = Secret::new(p521::elliptic_curve::point::AffineCoordinates::x(
        shared.expose(),
    ));
    out[..z.expose().len()].copy_from_slice(z.expose().as_slice());
    Ok(z.expose().len())
}

/// secp256k1 ECDH — 32-byte shared x-coordinate.
fn ecdh_k256(scalar: &[u8; 32], peer_point: &[u8], out: &mut [u8]) -> Result<usize, EcError> {
    let sk = k256::SecretKey::from_bytes(&k256::FieldBytes::from(*scalar))
        .map_err(|_| EcError::Failed)?;
    let peer = sec1_peer::<k256::Secp256k1>(peer_point)?;
    let shared = k256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), peer.as_affine());
    let z = shared.raw_secret_bytes();
    out[..z.len()].copy_from_slice(z.as_slice());
    Ok(z.len())
}

// brainpoolP256r1 / brainpoolP384r1 (bp256/bp384 0.14). These
// crates leave `SigningKey`/`VerifyingKey` generic in `ecdsa`, so name them there;
// signing is deterministic RFC 6979 (bp `sha256`/`sha384` feature) like P-256/P-384.

/// brainpoolP256r1 ECDSA — raw `r ‖ s` (64 bytes).
#[inline(never)]
fn sign_bp256(s: &[u8; 32], prehash: &[u8], out: &mut [u8]) -> Result<usize, EcError> {
    let d = Secret::new({
        let key = bp256::r1::SecretKey::from_bytes(&bp256::r1::FieldBytes::from(*s))
            .map_err(|_| EcError::Failed)?;
        key.to_nonzero_scalar()
    });
    let sig = crate::comb_brainpool::p256::sign(d.expose(), prehash);
    let b = sig.to_bytes();
    out[..b.len()].copy_from_slice(b.as_slice());
    Ok(b.len())
}

/// brainpoolP384r1 ECDSA — raw `r ‖ s` (96 bytes).
#[inline(never)]
fn sign_bp384(s: &[u8; 48], prehash: &[u8], out: &mut [u8]) -> Result<usize, EcError> {
    let d = Secret::new({
        let key = bp384::r1::SecretKey::from_bytes(&bp384::r1::FieldBytes::from(*s))
            .map_err(|_| EcError::Failed)?;
        key.to_nonzero_scalar()
    });
    let sig = crate::comb_brainpool::p384::sign(d.expose(), prehash);
    let b = sig.to_bytes();
    out[..b.len()].copy_from_slice(b.as_slice());
    Ok(b.len())
}

/// brainpoolP256r1 public point: SEC1 uncompressed `04 ‖ x ‖ y` (65 bytes).
fn pubkey_bp256(s: &[u8; 32], out: &mut [u8]) -> Result<usize, EcError> {
    let k = bp256::r1::SecretKey::from_bytes(&bp256::r1::FieldBytes::from(*s))
        .map_err(|_| EcError::Failed)?;
    let d = Secret::new(k.to_nonzero_scalar());
    let pt = crate::comb_brainpool::p256::mul(d.expose())
        .to_affine()
        .to_sec1_point(false);
    let b = pt.as_bytes();
    out[..b.len()].copy_from_slice(b);
    Ok(b.len())
}

/// brainpoolP384r1 public point: SEC1 uncompressed `04 ‖ x ‖ y` (97 bytes).
fn pubkey_bp384(s: &[u8; 48], out: &mut [u8]) -> Result<usize, EcError> {
    let k = bp384::r1::SecretKey::from_bytes(&bp384::r1::FieldBytes::from(*s))
        .map_err(|_| EcError::Failed)?;
    let d = Secret::new(k.to_nonzero_scalar());
    let pt = crate::comb_brainpool::p384::mul(d.expose())
        .to_affine()
        .to_sec1_point(false);
    let b = pt.as_bytes();
    out[..b.len()].copy_from_slice(b);
    Ok(b.len())
}

/// brainpoolP256r1 ECDH — SEC1 peer point, 32-byte shared x-coordinate.
#[inline(never)]
fn ecdh_bp256(scalar: &[u8; 32], peer_point: &[u8], out: &mut [u8]) -> Result<usize, EcError> {
    let sk = bp256::r1::SecretKey::from_bytes(&bp256::r1::FieldBytes::from(*scalar))
        .map_err(|_| EcError::Failed)?;
    let pk = sec1_peer::<bp256::BrainpoolP256r1>(peer_point)?;
    let scalar = Secret::new(sk.to_nonzero_scalar());
    let point = crate::ecdh_bp256::mul(&pk, scalar.expose())?;
    let z = Secret::new(bp256::elliptic_curve::point::AffineCoordinates::x(
        point.expose(),
    ));
    out[..z.expose().len()].copy_from_slice(z.expose().as_slice());
    Ok(z.expose().len())
}

/// brainpoolP384r1 ECDH — SEC1 peer point, 48-byte shared x-coordinate.
#[inline(never)]
fn ecdh_bp384(scalar: &[u8; 48], peer_point: &[u8], out: &mut [u8]) -> Result<usize, EcError> {
    let sk = bp384::r1::SecretKey::from_bytes(&bp384::r1::FieldBytes::from(*scalar))
        .map_err(|_| EcError::Failed)?;
    let pk = sec1_peer::<bp384::BrainpoolP384r1>(peer_point)?;
    let scalar = Secret::new(sk.to_nonzero_scalar());
    let point = crate::ecdh_bp384::mul(&pk, scalar.expose())?;
    let z = Secret::new(bp384::elliptic_curve::point::AffineCoordinates::x(
        point.expose(),
    ));
    out[..z.expose().len()].copy_from_slice(z.expose().as_slice());
    Ok(z.expose().len())
}

/// X25519 ECDH (OpenPGP Cv25519, PIV X25519): the big-endian MPI scalar reversed
/// into RFC 7748's little-endian (x25519-dalek clamps), against the bare 32-byte u —
/// a YubiKey 5.8.0 refuses the `0x40`-prefixed native form in both applets.
fn ecdh_x25519(scalar_be: &[u8; 32], peer_point: &[u8], out: &mut [u8]) -> Result<usize, EcError> {
    let peer: [u8; 32] = peer_point.try_into().map_err(|_| EcError::BadPoint)?;
    let mut le = Secret::new(*scalar_be);
    le.expose_mut().reverse();
    let mut shared = Secret::new(x25519_dalek::x25519(*le.expose(), peer));
    le.wipe();
    // A small-order peer agrees to all zeros whatever the scalar: RFC 7748 §6.1
    // allows refusing it, a YubiKey 5.8.0 does. The OR-fold keeps it branch-free.
    if shared.expose().iter().fold(0, |acc, b| acc | b) == 0 {
        return Err(EcError::RejectedPoint);
    }
    out[..32].copy_from_slice(shared.expose());
    shared.wipe();
    Ok(32)
}

#[cfg(test)]
#[path = "key_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "key_x25519_tests.rs"]
mod x25519_tests;

#[cfg(test)]
#[path = "key_ed25519_tests.rs"]
mod ed25519_tests;

#[cfg(test)]
#[path = "key_bp_kat.rs"]
mod bp_kat;

#[cfg(test)]
#[path = "key_wycheproof_tests.rs"]
mod wycheproof_tests;

#[cfg(test)]
#[path = "key_p521_tests.rs"]
mod p521_tests;

#[cfg(test)]
#[path = "key_bp384_tests.rs"]
mod bp384_tests;

#[cfg(test)]
#[path = "key_bp256_tests.rs"]
mod bp256_tests;
