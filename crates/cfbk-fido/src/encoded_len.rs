// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use crate::error::CtapError;
use minicbor::{Encoder, encode::Write};

/// A writer that keeps nothing and counts what passes through.
pub(crate) struct Tally(u64);

impl Write for Tally {
    type Error = core::convert::Infallible;

    fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
        self.0 += buf.len() as u64;
        Ok(())
    }
}

/// How many bytes `write` encodes — a CBOR byte string needs its length first.
pub(crate) fn encoded_len(
    write: impl FnOnce(&mut Encoder<Tally>) -> Result<(), CtapError>,
) -> Result<u64, CtapError> {
    let mut enc = Encoder::new(Tally(0));
    write(&mut enc)?;
    Ok(enc.writer().0)
}
