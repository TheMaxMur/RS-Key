// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Bridges CTAPHID MSG/CBOR to the applet layer. The file system is shared with
//! the CCID handler through a `RefCell`, borrowed only for the duration of one
//! synchronous dispatch — never across an `.await` on the device.

use core::cell::RefCell;

use cfbk_crypto::{Device, FusedKey, read_fused};
use cfbk_fs::{Fs, Storage};
use cfbk_sdk::apdu::Apdu;
use cfbk_sdk::{Applet, Dispatcher, ResBuf};
use cfbk_vendor::VendorApplet;
use zeroize::Zeroize;

use crate::Hooks;

const RESP_CAP: usize = cfbk_usb::ctaphid::CTAP_MAX_MESSAGE;
const SCRATCH_CAP: usize = cfbk_usb::ctaphid::CTAP_MAX_RESPONSE;
// getInfo advertises `maxMsgSize` from a LITERAL in `cfbk-fido`, which does not
// depend on `cfbk-usb` — this crate is the only one that sees both, so nothing else
// stops the two drifting. Over-declare it and a conforming platform sends a message
// the transport drops before any CBOR is read; `MAX_FRAGMENT_LENGTH` (the
// largeBlobs ceiling) is derived from the same literal and rides on this too.
// `cfg(not(kani))` for the reason its sibling in `cfbk-usb` carries: this is about
// the SHIPPED width, and `CTAP_MAX_MESSAGE` deliberately shrinks to two
// continuation frames under Kani (ctaphid.rs[INIT_DATA + 2]), where CBMC runs out of memory
// at the real one. Unguarded it does not fail a proof — it stops `cfbk-device`
// COMPILING, so every harness in the crate goes with it.
#[cfg(not(kani))]
const _: () = assert!(cfbk_fido::consts::MAX_MSG_SIZE as usize == RESP_CAP);
#[cfg(not(kani))]
const _: () = assert!(cfbk_fido::consts::MAX_EA_RESPONSE as usize <= SCRATCH_CAP);

/// Raw, non-secret implementation fields exported only by the host emulator.
/// The phase-4 validator owns β; this type must not pre-interpret the fields as
/// model state.
#[cfg(feature = "security-trace")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SecurityTraceSnapshot {
    pub pin_record_len: Option<usize>,
    pub pin_retries_raw: Option<u8>,
    pub always_uv_record_len: Option<usize>,
    pub always_uv_raw: Option<u8>,
    pub persistent_grant_record: bool,
    pub backup_sealed_record: bool,
    pub seed_plain_record: bool,
    pub seed_encrypted_record: bool,
    pub credential_slots_raw: u16,
    pub rp_slots_raw: u16,
    pub token_in_use_raw: bool,
    pub token_permissions_raw: u8,
    pub token_has_rp_id_raw: bool,
    pub token_user_present_raw: bool,
    pub token_user_verified_raw: bool,
    pub soft_lock_raw: bool,
    pub pin_mismatches_raw: u8,
    pub cm_channel_raw: u32,
    pub cm_rp_counter_raw: u16,
    pub cm_rp_total_raw: u16,
    pub cm_cred_counter_raw: u16,
    pub cm_cred_total_raw: u16,
    pub warm_boot_raw: bool,
    pub channel_raw: u32,
    pub keydev_ram_raw: bool,
}

pub struct AppletHandler<'a, S: Storage, R: cfbk_sdk::Rng + 'static, VP: cfbk_vendor::Platform> {
    fs: &'a RefCell<Fs<S>>,
    hooks: &'a RefCell<dyn Hooks<S>>,
    disp: Dispatcher,
    vendor: VendorApplet<'a, VP>,
    /// The hardware TRNG, shared with the CCID/OpenPGP transport through a
    /// `RefCell` (borrowed only for one synchronous dispatch, never across an
    /// `.await`), like the flash `Fs`.
    rng: &'a RefCell<R>,
    /// Cross-message PIN/UV-auth state (PIN token, the ephemeral ECDH key …);
    /// lives for one power cycle. **Borrowed, not owned**: the CCID transport
    /// reaches the same FIDO applet, and a second copy of this would hand a host a
    /// second per-boot [`cfbk_fido::consts::PIN_MISMATCH_LIMIT`] budget — the
    /// restart-by-reboot attack `restore_pin_lock` exists to close.
    fido_state: &'a RefCell<cfbk_fido::FidoState>,
    /// Physical user presence (BOOTSEL by default, optionally a GPIO button),
    /// shared with the OpenPGP applet through a
    /// `RefCell`; borrowed only for a touch wait inside one dispatch.
    presence: &'a RefCell<dyn cfbk_sdk::UserPresence>,
    serial_id: [u8; 8],
    serial_hash: [u8; 32],
    /// How to read the OTP MKEK, once provisioned — never the key itself, so no
    /// copy of it sits in this applet's memory between operations.
    mkek_source: Option<FusedKey>,
    resp: [u8; SCRATCH_CAP],
}

impl<'a, S: Storage, R: cfbk_sdk::Rng + 'static, VP: cfbk_vendor::Platform>
    AppletHandler<'a, S, R, VP>
{
    #[allow(clippy::too_many_arguments)] // one-time wiring from the worker
    pub fn new<PR: cfbk_sdk::UserPresence + 'static>(
        fs: &'a RefCell<Fs<S>>,
        rng: &'a RefCell<R>,
        hooks: &'a RefCell<dyn Hooks<S>>,
        // One physical presence source: CTAP user presence and the vendor applet's
        // gated arms (this transport also dispatches the vendor AID) are the same
        // button behind two traits.
        presence: &'a RefCell<PR>,
        // The one FIDO session state of the device, shared with the CCID transport's
        // FIDO applet. Initialised here, where the boot canary and the TRNG are.
        fido_state: &'a RefCell<cfbk_fido::FidoState>,
        vendor_platform: VP,
        serial_id: [u8; 8],
        serial_hash: [u8; 32],
        mkek_source: Option<FusedKey>,
        devk: Option<FusedKey>,
    ) -> Self {
        // The OTP DEVK signs audit-journal checkpoints (cfbk_fido::journal); it
        // rides in FidoState so the pure FIDO logic stays caller-supplied.
        // A fresh session, because building the handler IS the power-up: the state is
        // borrowed now rather than owned, so it has to be cleared here instead of by
        // its own construction. Its `Drop` zeroizes whatever the last one held.
        let mut st = fido_state.borrow_mut();
        *st = cfbk_fido::FidoState::new();
        // Restore the clientPIN soft lock if the last boot was a warm reset: the
        // canary survives `sys_reset` but not a real power cycle, which is the
        // distinction CTAP 2.1 §6.5.5.6 draws. The same canary reports the warm
        // boot itself, which §6.6's reset window keys on.
        let boot = hooks.borrow_mut().boot_state();
        st.restore_pin_lock(boot.lock);
        st.warm_boot = boot.warm;
        st.devk_source = devk;
        // Generate the clientPIN ephemeral key-agreement key at power-up (CTAP 2.1
        // §6.5.5.7), not lazily on the first clientPIN — so the first PIN entry
        // after plug-in doesn't pay the one-time ~40 ms `d·G`. The TRNG is seeded
        // by the time the worker builds the handler.
        st.ensure_initialized(&mut *rng.borrow_mut());
        drop(st);
        Self {
            fs,
            hooks,
            disp: Dispatcher::new(),
            vendor: VendorApplet::new(vendor_platform, presence),
            rng,
            fido_state,
            presence,
            serial_id,
            serial_hash,
            mkek_source,
            resp: [0; SCRATCH_CAP],
        }
    }

    /// Wipe the response buffer — it can hold a PIN token or other secrets after
    /// a dispatch. Called by the worker once the response has been handed off.
    pub fn scrub(&mut self) {
        #[expect(
            clippy::disallowed_methods,
            reason = "the response buffer outlives every dispatch; the worker wipes it after each hand-off"
        )]
        self.resp.zeroize();
    }

    /// Lend the complete response buffer to the board's volatile SRAM wipe.
    pub fn scrub_with(&mut self, wipe: impl FnOnce(&mut [u8])) {
        wipe(&mut self.resp);
    }

    /// Secure-reboot wipe: the response buffer, the vendor dispatcher's chain and
    /// held tail, and the cross-message FIDO auth state — `reset` zeroizes the
    /// PIN/UV token, session key and ephemeral ECDH scalar via their `Drop` impls.
    pub fn scrub_secrets(&mut self) {
        // Every field is named, so a new one does not compile until its wipe is decided.
        let Self {
            fs,
            hooks: _,
            disp,
            vendor,
            rng: _,
            fido_state,
            presence: _,
            // The chip serial and its hash, both public.
            serial_id: _,
            serial_hash: _,
            // How to read the fused key, not the key.
            mkek_source: _,
            resp,
        } = self;
        vendor.deselect(&mut *fs.borrow_mut());
        disp.clear_selection();
        disp.clear_pending();
        disp.clear_chaining();
        #[expect(
            clippy::disallowed_methods,
            reason = "the response buffer outlives every dispatch; the secure reboot wipes it with the FIDO auth state"
        )]
        resp.zeroize();
        fido_state.borrow_mut().reset();
    }

    /// A transport reset drops authorization without granting a new per-boot PIN budget.
    pub fn reset_transport_session(&mut self) {
        let lock = self.fido_state.borrow().pin_lock();
        self.scrub_secrets();
        self.fido_state.borrow_mut().restore_pin_lock(lock);
    }
}

// Synchronous dispatch called by the worker (`crate::worker`) on the thread
// executor; the CTAPHID transport reaches it through the worker handshake.
impl<S: Storage, R: cfbk_sdk::Rng + 'static, VP: cfbk_vendor::Platform> AppletHandler<'_, S, R, VP> {
    /// Capture the raw fields consumed by the phase-4 β mapper. This is compiled
    /// only into the emulator's trace build and contains no verifier, token, seed,
    /// credential, or rpId bytes.
    #[cfg(feature = "security-trace")]
    pub fn security_trace_snapshot(&mut self) -> SecurityTraceSnapshot {
        use cfbk_fido::consts::{
            EF_ALWAYS_UV, EF_BACKUP_SEALED, EF_CRED, EF_KEY_DEV, EF_KEY_DEV_ENC, EF_PAUTHTOKEN,
            EF_PIN, EF_RP, MAX_RESIDENT_CREDENTIALS,
        };

        let mut fs = self.fs.borrow_mut();
        let pin_size = fs.size(EF_PIN);
        let pin_retries = cfbk_fido::clientpin::pin_retries_left(&mut fs);
        let mut always_uv = [0u8; 1];
        let always_uv_size = fs.size(EF_ALWAYS_UV);
        let always_uv_raw = match fs.read(EF_ALWAYS_UV, &mut always_uv) {
            Some(1) => Some(always_uv[0]),
            _ => None,
        };
        let mut credentials = [false; MAX_RESIDENT_CREDENTIALS as usize];
        let mut rps = [false; MAX_RESIDENT_CREDENTIALS as usize];
        fs.present_slots(EF_CRED, &mut credentials);
        fs.present_slots(EF_RP, &mut rps);
        let st = self.fido_state.borrow();
        let lock = st.pin_lock();

        SecurityTraceSnapshot {
            pin_record_len: pin_size,
            pin_retries_raw: pin_retries,
            always_uv_record_len: always_uv_size,
            always_uv_raw,
            persistent_grant_record: fs.has_key(EF_PAUTHTOKEN),
            backup_sealed_record: fs.exists(EF_BACKUP_SEALED),
            seed_plain_record: fs.exists(EF_KEY_DEV.get()),
            seed_encrypted_record: fs.exists(EF_KEY_DEV_ENC.get()),
            credential_slots_raw: credentials.iter().filter(|present| **present).count() as u16,
            rp_slots_raw: rps.iter().filter(|present| **present).count() as u16,
            token_in_use_raw: st.paut.in_use,
            token_permissions_raw: st.paut.permissions,
            token_has_rp_id_raw: st.paut.has_rp_id,
            token_user_present_raw: st.paut.user_present,
            token_user_verified_raw: st.paut.user_verified,
            soft_lock_raw: lock.engaged,
            pin_mismatches_raw: lock.mismatches,
            cm_channel_raw: st.cm.channel,
            cm_rp_counter_raw: st.cm.rp_counter,
            cm_rp_total_raw: st.cm.rp_total,
            cm_cred_counter_raw: st.cm.cred_counter,
            cm_cred_total_raw: st.cm.cred_total,
            warm_boot_raw: st.warm_boot,
            channel_raw: st.channel,
            keydev_ram_raw: st.keydev_dec.is_some(),
        }
    }

    /// α from the same implementation state. Unlike the raw snapshot, this is a
    /// claimed abstraction and is therefore checked rather than trusted.
    #[cfg(feature = "security-trace")]
    pub fn security_trace_abstract_token(&mut self) -> cfbk_fido::AbstractTokenState {
        use cfbk_fido::consts::{EF_PAUTHTOKEN, EF_PIN};

        let mut fs = self.fs.borrow_mut();
        self.fido_state
            .borrow_mut()
            .abstract_token(cfbk_fido::TokenPersistentView {
                pin_set: fs.exists(EF_PIN),
                persistent_grant: fs.has_key(EF_PAUTHTOKEN),
            })
    }

    /// Whether §6.1.2 step 6.3's built-in-UV upgrade is available on this build —
    /// the first conjunct of `crates/cfbk-fido/src/clientpin.rs::builtin_uv_enabled[EF_PIN]`. An INPUT to
    /// the token-less makeCredential gate the phase-4 replay states, not state:
    /// with a pad, `alwaysUv` upgrades a token-less request instead of refusing
    /// it, so a recording that did not carry this could not tell the two apart.
    ///
    /// `test` joins the cfg for the reason `makecredential::assurance` carries it:
    /// the committed trace has `builtin_uv` FALSE in every event, so nothing in
    /// the replay can tell this from a hard-wired `false`. The crate's own test
    /// can, and the gate runs it without the feature.
    #[cfg(any(test, feature = "security-trace"))]
    pub fn security_trace_builtin_uv(&self) -> bool {
        self.presence.borrow().uv_available()
    }

    /// Drop any applet selected over CTAPHID_MSG. Called (via the worker) on a
    /// CTAPHID_INIT so a fresh session starts with nothing selected — U2F has no
    /// SELECT and must not inherit a prior vendor-AID selection.
    pub fn deselect_msg(&mut self) {
        self.disp.clear_selection();
    }

    pub fn handle_msg(&mut self, apdu: &[u8], now_ms: u64) -> &[u8] {
        if self.fs.borrow().storage_state() == cfbk_fs::storage::StorageState::Recovery {
            self.resp[..2].copy_from_slice(&cfbk_sdk::Sw::MEMORY_FAILURE.to_bytes());
            return &self.resp[..2];
        }
        // U2F (CTAP1) has no SELECT over CTAPHID: route its INS straight to the
        // FIDO applet when nothing else is selected, in U2F HID's own framing. A
        // vendor AID SELECT takes the dispatcher path below.
        const INS_SELECT: u8 = 0xA4;
        if self.disp.current().is_none() && apdu.get(1).is_some_and(|&ins| ins != INS_SELECT) {
            let parsed: Apdu<'_> = match cfbk_fido::u2f::hid_apdu(apdu) {
                Ok(parsed) => parsed,
                Err(sw) => {
                    self.resp[..2].copy_from_slice(&sw.to_bytes());
                    return &self.resp[..2];
                }
            };
            // Borrow only the serial fields so rng/state/resp stay free.
            let mkek = read_fused(self.mkek_source);
            let Some(dev) = Device::fused(&self.serial_hash, &self.serial_id, &mkek) else {
                self.resp[..2].copy_from_slice(&cfbk_sdk::Sw::FUSED_KEY_UNREAD.to_bytes());
                return &self.resp[..2];
            };
            let (sw, n) = {
                let mut fsb = self.fs.borrow_mut();
                let mut rngb = self.rng.borrow_mut();
                let mut presence = self.presence.borrow_mut();
                let mut stb = self.fido_state.borrow_mut();
                let mut ctx = cfbk_fido::Ctx {
                    dev,
                    fs: &mut *fsb,
                    rng: &mut *rngb,
                    state: &mut stb,
                    now_ms,
                    presence: &mut *presence,
                };
                cfbk_fido::u2f::process_u2f(&mut ctx, &parsed, &mut self.resp[..RESP_CAP - 2])
            };
            self.resp[n..n + 2].copy_from_slice(&sw.to_bytes());
            return &self.resp[..n + 2];
        }

        // The body, one CCID frame's at most (the dispatcher's limit), then the status word.
        let (sw, n) = {
            let mut res = ResBuf::new(&mut self.resp[..RESP_CAP - 2]);
            let mut applets: [&mut dyn Applet<Fs<S>>; 1] = [&mut self.vendor];
            let mut fsb = self.fs.borrow_mut();
            let sw = self.disp.process(apdu, &mut applets, &mut *fsb, &mut res);
            (sw, res.len())
        };
        self.resp[n..n + 2].copy_from_slice(&sw.to_bytes());
        &self.resp[..n + 2]
    }

    /// `now_ms` is measured since the USB *attach*, not since power-up: the §6.6
    /// reset window a host has to hit runs from the moment the device could answer
    /// at all. The transport owns that clock, so it supplies it.
    pub fn handle_cbor(&mut self, cid: u32, data: &[u8], now_ms: u64) -> &[u8] {
        if self.fs.borrow().storage_state() == cfbk_fs::storage::StorageState::Recovery {
            self.resp[0] = cfbk_fido::CtapError::Other.as_u8();
            return &self.resp[..1];
        }
        // The trusted display re-keyed or rejected the clientPIN, or wiped the device,
        // since the last command: end every session credential the PIN authorized before
        // this one can use it. Set on the display task, taken by whichever transport runs first.
        //
        // RAM only. §6.5.5.6 step 15's persistent half used to be signalled through
        // this same flag, which an APDU-only warm reboot dropped before any CBOR command
        // consumed it — leaving the `pcmr` grant live for ever (audit run-37). It is
        // now revoked inside the write that installs the new verifier.
        crate::reset_token_on_local_pin_change(self.hooks, self.fido_state, self.rng);
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = Device::fused(&self.serial_hash, &self.serial_id, &mkek) else {
            self.resp[0] = cfbk_fido::CtapError::FUSED_KEY_UNREAD.as_u8();
            return &self.resp[..1];
        };
        // Which CTAPHID channel is asking. Cross-message state a second process on
        // its own channel must not be able to ride — the seed-backup MSE key —
        // binds to this (see `FidoState::take_mse`).
        self.fido_state.borrow_mut().channel = cid;
        let n = {
            let mut fsb = self.fs.borrow_mut();
            let mut rngb = self.rng.borrow_mut();
            let mut presence = self.presence.borrow_mut();
            let mut stb = self.fido_state.borrow_mut();
            let mut ctx = cfbk_fido::Ctx {
                dev,
                fs: &mut *fsb,
                rng: &mut *rngb,
                state: &mut stb,
                now_ms,
                presence: &mut *presence,
            };
            let cap = cbor_capacity(data, self.resp.len());
            cfbk_fido::process_cbor(&mut ctx, data, &mut self.resp[..cap])
        };
        // After the dispatch, so the lock handed over is the one this command left — the
        // CCID transport hands its own over the same way.
        crate::persist_pin_lock(self.hooks, self.fido_state);
        // A vendor (0x41) command may persist EF_LED_CONF / EF_PHY, whose live effect
        // is outside the file system; re-apply it after the write, as CCID does.
        crate::apply_vendor_config(self.hooks, self.fs, self.fido_state);
        &self.resp[..n]
    }
}

fn cbor_capacity(data: &[u8], available: usize) -> usize {
    if data.first() == Some(&cfbk_fido::consts::CTAP_MAKE_CREDENTIAL) {
        available
    } else {
        RESP_CAP
    }
}

#[cfg(test)]
#[path = "ctap_tests.rs"]
mod tests;
