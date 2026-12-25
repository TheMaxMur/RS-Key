// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Statement selection after the enterprise RP policy has been evaluated.

use super::{AttFmtPref, CredKey};

#[derive(Clone, Copy)]
pub(super) enum Statement {
    None,
    Basic,
    #[cfg(feature = "pqc-attestation")]
    Issued,
    SelfSigned {
        alg: i64,
        capacity: Option<usize>,
    },
}

impl Statement {
    pub(super) fn select(
        pref: &AttFmtPref,
        ea_requested: bool,
        ea_performed: bool,
        alg: i64,
        key: &CredKey,
    ) -> Self {
        if *pref == AttFmtPref::NoneOnly && !ea_performed {
            return Self::None;
        }
        // F-6 keeps the certificate even for an unlisted enterprise RP.
        if ea_requested {
            return Self::Basic;
        }
        // Keep the exact COSE alias. Windows Hello needs a leaf for Ed25519.
        // ML-DSA-87 can exceed CTAPHID and requires an explicit build choice.
        let capacity = match key {
            CredKey::Ed25519(_) => return Self::Basic,
            CredKey::MlDsa87(_) if !cfg!(feature = "pqc-self-attestation") => return Self::Basic,
            CredKey::MlDsa44(_) => Some(cfbk_crypto::MLDSA44_SIG_LEN),
            CredKey::MlDsa65(_) => Some(cfbk_crypto::MLDSA65_SIG_LEN),
            CredKey::MlDsa87(_) => Some(cfbk_crypto::MLDSA87_SIG_LEN),
            #[cfg(feature = "composite-pqc")]
            CredKey::Composite(key) => {
                if key.suite.pq == super::CURVE_MLDSA87 && !cfg!(feature = "pqc-self-attestation") {
                    return Self::Basic;
                }
                Some(key.suite.signature_capacity())
            }
            CredKey::P256(_) | CredKey::P384(_) | CredKey::P521(_) | CredKey::K256(_) => None,
        };
        Self::SelfSigned { alg, capacity }
    }
}
