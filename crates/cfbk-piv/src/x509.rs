// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! PIV's certificates, built by `cfbk-x509`: names `cfb-Key PIV {Slot|Attestation} %X`,
//! SHA-256 for statements, and on attestation certs the Yubico OIDs
//! 1.3.6.1.4.1.41482.3.3 (firmware version), .3.7 (serial, DER INTEGER), .3.8
//! (pin/touch policy) and .3.9 (form factor), as a YubiKey's PIV attestation carries.

pub(crate) use issuer::{issuer, take};
use cfbk_ec::PrivKey;
use cfbk_sdk::Rng;
use cfbk_sdk::Sw;
mod issuer;
pub use cfbk_x509::{MAX_CERT, Spki};

use crate::files::SLOT_ATTESTATION;

const OID_YK_FIRMWARE: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xC4, 0x0A, 0x03, 0x03];
const OID_YK_SERIAL: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xC4, 0x0A, 0x03, 0x07];
const OID_YK_POLICY: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xC4, 0x0A, 0x03, 0x08];
const OID_YK_FORMFACTOR: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xC4, 0x0A, 0x03, 0x09];
pub(crate) fn attestation_point(object: &[u8]) -> Option<&[u8]> {
    Some(issuer(object)?.public)
}

/// Yubico attestation-statement extensions.
pub struct AttestExt {
    pub firmware: [u8; 3],
    pub serial: [u8; 4],
    /// `[pin_policy, touch_policy]` from the slot metadata.
    pub policy: [u8; 2],
}

fn slot_label(attestation: bool, slot: u8) -> ([u8; 40], usize) {
    let mut buf = [0u8; 40];
    let prefix: &[u8] = if attestation {
        b"cfb-Key PIV Attestation "
    } else {
        b"cfb-Key PIV Slot "
    };
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let digit = |nibble: u8| HEX.get(usize::from(nibble)).copied().unwrap_or_default();
    let hex = [digit(slot >> 4), digit(slot & 0xF)];
    let digits = if slot >= 0x10 { &hex[..] } else { &hex[1..] };
    let mut n = 0;
    for (dst, &b) in buf.iter_mut().zip(prefix.iter().chain(digits)) {
        *dst = b;
        n += 1;
    }
    (buf, n)
}

fn x509_sw(e: cfbk_x509::Error) -> Sw {
    e.sw(crate::ec_sw)
}

pub fn self_signed(
    point: &[u8],
    signer: &PrivKey,
    rng: &mut dyn Rng,
    out: &mut [u8],
) -> Result<usize, Sw> {
    let (label, n) = slot_label(false, SLOT_ATTESTATION);
    let cn = label.get(..n).ok_or(Sw::EXEC_ERROR)?;
    let cert = cfbk_x509::Cert {
        subject_cn: cn,
        issuer_cn: cn,
        spki: Spki::Ec {
            curve: signer.curve(),
            point,
        },
        sha384: true,
        ca_pathlen: Some(1),
        extra: &[],
    };
    cfbk_x509::build(&cert, signer, rng, out).map_err(x509_sw)
}

pub(crate) fn statement(
    slot: u8,
    spki: Spki,
    att: AttestExt,
    issuer: issuer::Certificate,
    signer: &crate::attestation::Signer,
    rng: &mut dyn Rng,
    out: &mut [u8],
) -> Result<usize, Sw> {
    let (label, n) = slot_label(true, slot);
    let mut device = [0; 7];
    let len = cfbk_x509::der_uint(&att.serial, &mut device).map_err(x509_sw)?;
    let cert = cfbk_x509::Cert {
        subject_cn: label.get(..n).ok_or(Sw::EXEC_ERROR)?,
        issuer_cn: &[],
        spki,
        sha384: false,
        ca_pathlen: None,
        extra: &[
            (OID_YK_FIRMWARE, &att.firmware),
            (OID_YK_SERIAL, device.get(..len).ok_or(Sw::EXEC_ERROR)?),
            (OID_YK_POLICY, &att.policy),
            (OID_YK_FORMFACTOR, &[cfbk_sdk::FORM_FACTOR]),
        ],
    };
    let mut serial = [0; 16];
    rng.fill(&mut serial);
    serial[0] = (serial[0] & 0x7f) | 0x40;
    let fallback = cfbk_crypto::sha1(issuer.public);
    let issuer = cfbk_x509::Issuer {
        name_der: issuer.subject,
        validity_der: issuer.validity,
        key_id: issuer.ski.unwrap_or(&fallback),
    };
    let algorithm = if signer.rsa() {
        cfbk_x509::Signature::RsaSha256
    } else {
        cfbk_x509::Signature::EcdsaSha256
    };
    cfbk_x509::issue(
        &cert,
        &issuer,
        algorithm,
        &serial,
        |digest, sig| signer.sign(digest, rng, sig),
        out,
    )
}

/// DER ECDSA response for GENERAL AUTHENTICATE.
pub fn ecdsa_sig_der(raw: &[u8], out: &mut [u8]) -> Result<usize, Sw> {
    cfbk_x509::ecdsa_der(raw, out).map_err(x509_sw)
}

#[cfg(test)]
#[path = "x509_tests.rs"]
mod tests;
