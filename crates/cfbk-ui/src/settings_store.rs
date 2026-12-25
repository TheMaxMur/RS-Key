// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! On-device display settings. `cfbk-display` reads this record before the
//! splash screen and writes it when preferences change. The touch timeout
//! lives separately in `EF_PHY` so the host and panel share that preference.
//!
//! The first three bytes set brightness and sleep. Later firmware appended
//! the PIN flags, then a theme ID. Overlaying a known prefix onto defaults
//! preserves old settings and ignores fields added by future versions.

/// `EF_DISPLAY` length: `[brightness, sleep_secs_be(2), flags, theme]`.
pub const CONF_LEN: usize = 5;
const FLAGS_LEN: usize = 4;

/// The original layout (`[brightness, sleep_secs_be(2)]`, no flags byte). A record
/// written before the flags byte existed is exactly this long; [`DisplayConfig::apply_block`]
/// still reads its two fields and leaves the flags at their default, so an already-provisioned
/// device keeps its brightness / sleep across the upgrade that added the byte.
const CORE_LEN: usize = 3;

/// Flags-byte bit 1: scramble the PIN pad's digits on every entry. Off by default —
/// it trades muscle memory for smudge/over-the-shoulder resistance, and the retry
/// budget makes a typo expensive (`PIN_MISMATCH_LIMIT` is three per power cycle), so
/// it is the owner's call rather than the firmware's.
pub const FLAG_SCRAMBLE_PIN: u8 = 0x02;

/// Flags-byte bit 0: the user chose "continue without a device PIN" at the
/// first-run prompt. Set, the panel never re-shows that onboarding screen (until a
/// factory reset wipes `EF_DISPLAY`); clear (the default), a PIN-less device is
/// offered the prompt once.
pub const FLAG_PIN_DECLINED: u8 = 0x01;

/// Default display-sleep timeout in seconds — the single source of truth: the
/// firmware derives its `DEFAULT_SLEEP_MS` from it, so a device with no record
/// blanks on the same schedule it did before this record existed.
pub const DEFAULT_SLEEP_SECS: u16 = 60;

/// Persisted preferences shared by the Display and Security menus.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DisplayConfig {
    /// Backlight level `1..=BRIGHTNESS_LEVELS`. Stored raw; the firmware clamps it
    /// to the valid range when it applies it to the PWM, so a corrupt or
    /// out-of-range byte can never blank or over-drive the panel.
    pub brightness: u8,
    /// Display-sleep timeout in seconds; `0` = Off (never blanks).
    pub sleep_secs: u16,
    /// The user has dismissed the first-run "set a device PIN?" prompt by choosing
    /// to continue without one — so the panel must not re-offer it. Cleared on a
    /// factory reset (which wipes the record), so a wiped device re-onboards.
    pub pin_declined: bool,
    /// Draw the PIN pad's digits in a fresh random order for every entry (Settings →
    /// Security → "Scramble PIN pad"). Off by default.
    pub scramble_pin: bool,
    /// The stable palette ID, independent of the order in the picker.
    pub theme: crate::ThemeId,
}

impl Default for DisplayConfig {
    fn default() -> Self {
        Self {
            brightness: crate::BRIGHTNESS_LEVELS,
            sleep_secs: DEFAULT_SLEEP_SECS,
            pin_declined: false,
            scramble_pin: false,
            theme: crate::ThemeId::default(),
        }
    }
}

impl DisplayConfig {
    /// Pack into the 5-byte wire block: `[brightness, sleep_secs_be, flags, theme]`
    /// (big-endian sleep, matching the phy record's byte order).
    pub fn encode(&self) -> [u8; CONF_LEN] {
        let s = self.sleep_secs.to_be_bytes();
        let mut flags = 0;
        if self.pin_declined {
            flags |= FLAG_PIN_DECLINED;
        }
        if self.scramble_pin {
            flags |= FLAG_SCRAMBLE_PIN;
        }
        [self.brightness, s[0], s[1], flags, self.theme as u8]
    }

    /// Overlay a stored block onto `self`, field by field. The brightness + sleep
    /// pair is read from any block at least `CORE_LEN` long (so the original
    /// flags-less record still loads, keeping `pin_declined` at its default); the
    /// flags byte is read only from a four-byte prefix. A future, longer
    /// block is read up to its known prefix. Anything shorter than `CORE_LEN` can
    /// only be flash corruption, so those fields stay at their defaults rather than
    /// half-applied.
    pub fn apply_block(&mut self, b: &[u8]) {
        if b.len() >= CORE_LEN {
            self.brightness = b[0];
            self.sleep_secs = u16::from_be_bytes([b[1], b[2]]);
        }
        if b.len() >= FLAGS_LEN {
            self.pin_declined = b[3] & FLAG_PIN_DECLINED != 0;
            self.scramble_pin = b[3] & FLAG_SCRAMBLE_PIN != 0;
        }
        if let Some(&id) = b.get(FLAGS_LEN) {
            self.theme = crate::ThemeId::from_byte(id);
        }
    }
}

#[cfg(kani)]
#[path = "settings_store_kani.rs"]
mod proofs;

#[cfg(test)]
#[path = "settings_store_tests.rs"]
mod tests;
