// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Bridges CCID `XfrBlock` APDUs to the applet dispatcher; selection state is
//! independent of the CTAPHID channel. On the device this runs on the worker
//! (thread executor), so on-card RSA keygen blocks here to completion while the
//! CCID transport, on its high-priority task, streams T=1 time-extensions.

use core::cell::RefCell;

use cfbk_crypto::FusedKey;
use cfbk_fs::{Fs, Storage};

use cfbk_mgmt::ManagementApplet;
use cfbk_oath::OathApplet;
use cfbk_openpgp::OpenpgpApplet;
use cfbk_openpgp::consts::INS_KEYPAIR_GEN;
use cfbk_otp::OtpApplet;
use cfbk_piv::PivApplet;
use cfbk_rescue::RescueApplet;
use cfbk_sdk::apdu::INS_GET_RESPONSE;
use cfbk_sdk::applet::RESP_BUILD;
use cfbk_sdk::{Apdu, Applet, Dispatcher, ResBuf, Sw};

use cfbk_vendor::VendorApplet;

use crate::Hooks;

// A CCID XfrBlock frame carries MAX_CCID_MSG (3072) minus the 10-byte CCID
// header = 3062 payload bytes. The applet response (body + 2-byte SW) must fit
// one frame; sizing this to the full message let a large response (e.g. a long
// OATH LIST) overrun the frame, and `run_xfr` silently dropped the tail incl. SW.
const RESP_CAP: usize = 3062;
const _: () = assert!(RESP_CAP == cfbk_usb::ccid::MAX_CCID_MSG - cfbk_usb::ccid::HEADER);
// One frame's body is what the dispatcher cuts a chained answer at and caps an
// unchained one to. Kani shrinks it with the chain buffer, so a proof sees 16 and
// this holds the width that ships.
#[cfg(not(kani))]
const _: () = assert!(cfbk_sdk::applet::FRAME_BODY == RESP_CAP - 2);
// The largest answer a command can ask back, PIV's object in its `53`, is built
// whole before the dispatcher cuts it into frames. Kani shrinks the build buffer,
// so a proof never builds one; this holds it for the width that ships.
#[cfg(not(kani))]
const _: () = assert!(cfbk_piv::MAX_OBJECT + 4 <= RESP_BUILD);

// The frame is the largest APDU a host can send or be sent. OpenPGP announces it in
// DO 7F66, which §7.7 lets a host take at its word; it said 2047 and 2048 over a
// 2038-byte frame once. Only this crate sees both constants.
const _: () = assert!(cfbk_openpgp::files::MAX_APDU_BYTES == RESP_CAP);
// A command chain reassembles a whole CCID message's worth, as a YubiKey 5.8.0 does,
// and PIV's largest object is that less the `5C 03 id 53 82 LL LL` header. Kani
// shrinks the chain buffer, so not there.
#[cfg(not(kani))]
const _: () = assert!(cfbk_sdk::applet::CHAIN_BUF_SIZE == cfbk_usb::ccid::MAX_CCID_MSG);
#[cfg(not(kani))]
const _: () = assert!(cfbk_piv::MAX_OBJECT + 9 == cfbk_sdk::applet::CHAIN_BUF_SIZE);

// OpenPGP announces a maximum DO length in its own crate, which cannot see this one.
// Every applet is handed at least one frame's body, so a DO of the announced length
// always fits the buffer GET DATA builds it in (E3's class).
const _: () = assert!(cfbk_openpgp::files::MAX_DO_BYTES <= RESP_CAP - 2);
// Same cliff, same reason, for the other number DO C0 announces: GET CHALLENGE
// serves `Le` bytes up to this maximum, straight into the body an applet is
// handed, and one byte over that body would answer `9000` with nothing in it.
// Its sibling assertion in `cfbk-openpgp` ties it to `FRAME_BODY`, which is as
// far as that crate can see; this one holds it to the CCID frame itself.
const _: () = assert!(cfbk_openpgp::files::MAX_CHALLENGE_BYTES <= RESP_CAP - 2);

/// Registration-order indices of the applets whose RSA keygen is fast-pathed.
const IDX_OPENPGP: usize = 1;
const IDX_PIV: usize = 5;

/// The YubiKey capability bit that gates each applet, in registration order
/// `[vendor, openpgp, management, oath, otp, piv, rescue, fido]`. `0` = always
/// available: management (the re-enable path), vendor and rescue (recovery) must
/// never be gated off, or `ykman config usb --disable` would be irreversible.
/// FIDO carries two applications behind one AID, and `cap_enabled` is an ANY test,
/// so its SELECT survives either being on and the applet gates the two commands
/// apart.
/// Refines `CfbKeyAdminSurface!AdminSurfaceAlwaysReachable` — SEC-ADM-001.
const APPLET_CAPS: [u16; 8] = [
    0,
    cfbk_devconf::CAP_OPENPGP,
    0,
    cfbk_devconf::CAP_OATH,
    cfbk_devconf::CAP_OTP,
    cfbk_devconf::CAP_PIV,
    0,
    cfbk_devconf::CAP_FIDO2 | cfbk_devconf::CAP_U2F,
];

/// YubiKey Management vendor commands carried over CTAPHID (logical, i.e.
/// `TYPE_INIT` already stripped by the transport). READ CONFIG (`0x42`) is what
/// `ykman` / Yubico Authenticator read to identify the key over the FIDO
/// interface. The DEFAULT build ALSO serves WRITE CONFIG (`0x43`) ungated, for
/// full ykman parity; `--features strict-config` refuses it (see the write arm).
const CTAP_READ_CONFIG: u8 = 0x42;
/// WRITE CONFIG (ykman `CTAP_WRITE_CONFIG`): persist the DeviceConfig blob. Served
/// only on the DEFAULT (permissive) build — under `strict-config` a config write
/// stays CCID/FIDO-CBOR-gated only, so this is not carried.
#[cfg(not(feature = "strict-config"))]
const CTAP_WRITE_CONFIG: u8 = 0x43;

pub struct CcidApplets<'a, S: Storage, R: cfbk_sdk::Rng + 'static, VP: cfbk_vendor::Platform> {
    fs: &'a RefCell<Fs<S>>,
    rng: &'a RefCell<R>,
    hooks: &'a RefCell<dyn Hooks<S>>,
    disp: Dispatcher,
    vendor: VendorApplet<'a, VP>,
    openpgp: OpenpgpApplet<'a>,
    management: ManagementApplet<'a>,
    oath: OathApplet<'a>,
    otp: OtpApplet<'a>,
    piv: PivApplet<'a>,
    rescue: RescueApplet<'a>,
    /// CTAP2 and U2F as ISO 7816 APDUs. Registered last, so the fast-path indices
    /// above stay valid; it holds no FIDO state of its own.
    fido: crate::ccid_fido::FidoCcidApplet<'a, R>,
    /// Cached enabled-applications mask from `EF_DEV_CONF`; reloaded when a config
    /// write sets the dirty latch. Gates CCID SELECT, the OTP keyboard interface
    /// and (via the worker) the FIDO2/U2F transports.
    enabled_caps: u16,
    resp: [u8; RESP_BUILD + 2],
}

/// The records that *gate* each applet, passed to [`cfbk_fs::Fs::factory_wipe`] so
/// they are removed only after everything else is provably gone. A device-wide wipe
/// bypasses each applet's own two-phase sweep, so it has to carry the same rule: a
/// prefix that took a gate record first and then lost power leaves the applet's
/// secrets reachable — either behind a *published* credential the next boot
/// re-provisions (PIV's PIN/PUK/retries and its 0x9B management key, whose slot keys
/// are not PIN-bound at rest; FIDO's PIN and `alwaysUv` latch) or, for OATH, behind
/// no credential at all, since its `select` derives `validated` from the absence of
/// the access code. OpenPGP's PW verifiers are uniformity — its DEK chain already
/// makes a restored default PW1 useless — but its UIF flags and every other arm are
/// load-bearing.
///
/// OpenPGP's arm answers to a second reason as well, and it is why `EF_KDF`,
/// `EF_SIG_COUNT` and `EF_SEX` joined it at 0x098C: the next boot's `scan_files`
/// re-seeds each of them to a published default, so a prefix that took one early
/// leaves a factory value beside a key still on the card — and for the KDF that is a
/// lockout, since the PW verifiers are taken over its output.
///
/// `EF_DEV_CONF` and its configuration lock are here too. They gate which applets are
/// reachable rather than whether a surviving secret is protected, and for FIDO, PIV,
/// OATH and OpenPGP the applet's own credential gate is in this set anyway. OTP is
/// the exception: its slot records are phase 1 with no gate of their own, and a
/// surviving static-password or HOTP slot emits on touch alone once `CAP_OTP` is
/// back. While no lock code is set the record is host-writable ungated and deferring
/// it denies nothing; once one is, a prefix that took the lock first would hand any
/// host the re-enable the owner locked away.
///
/// **This must stay a plain fold over the applets' own exported predicates.** The one
/// arm that was ever open-coded here is the one that went missing: OATH's
/// `is_oath_lock_fid` was private, so it could not be named from this crate and was
/// simply left out, and a torn device reset then served every surviving TOTP secret
/// unauthenticated (audit run-36). A new applet adds its predicate to its own crate
/// and one line here; `scripts/checks/gate_union.py` fails the gate when it does not.
pub fn gates_wiped_last(fid: u16) -> bool {
    cfbk_fido::is_fido_gate_fid(fid)
        || cfbk_piv::files::is_piv_gate_fid(fid)
        || cfbk_oath::is_oath_lock_fid(fid)
        || cfbk_openpgp::terminate::is_openpgp_gate_fid(fid)
        || cfbk_devconf::is_devconf_gate_fid(fid)
}

impl<'a, S: Storage, R: cfbk_sdk::Rng + 'static, VP: cfbk_vendor::Platform>
    CcidApplets<'a, S, R, VP>
{
    /// `serial_id` is the device chip id (its BCD-encoded 8-digit serial goes into
    /// the OpenPGP full AID); `rng` is the hardware TRNG, shared with the CTAPHID
    /// handler. `presence` is the one physical presence source (BOOTSEL by
    /// default, optionally a GPIO button, or the screen): it was five parameters
    /// of the same `&RefCell` back when each applet named its own trait, and the
    /// caller's concrete type coerces to `cfbk_sdk::UserPresence` here instead.
    #[allow(clippy::too_many_arguments)] // one-time wiring from the worker
    pub fn new<PR: cfbk_sdk::UserPresence + 'static>(
        fs: &'a RefCell<Fs<S>>,
        rng: &'a RefCell<R>,
        hooks: &'a RefCell<dyn Hooks<S>>,
        presence: &'a RefCell<PR>,
        // The device's one FIDO session state, shared with the CTAPHID handler that
        // initialises it — see `FidoCcidApplet::state`.
        fido_state: &'a RefCell<cfbk_fido::FidoState>,
        platform: &'a RefCell<dyn cfbk_rescue::Platform>,
        vendor_platform: VP,
        serial_id: [u8; 8],
        serial_hash: [u8; 32],
        mkek_source: Option<FusedKey>,
        devk: Option<FusedKey>,
        kv_total: u32,
        flash_size: u32,
        openpgp_mfr: u16,
    ) -> Self {
        Self {
            fs,
            rng,
            hooks,
            disp: Dispatcher::new(),
            // The vendor gates — reboot-to-BOOTSEL (P1=01) and the counter write —
            // take the same presence as the rescue applet (one `&RefCell<Presence>`
            // behind two traits), closing the cross-AID bypass of that gate.
            vendor: VendorApplet::new(vendor_platform, presence),
            openpgp: OpenpgpApplet::new(serial_id, serial_hash, mkek_source, rng, presence)
                .with_manufacturer(openpgp_mfr),
            management: ManagementApplet::new(serial_id, presence),
            // Touch-flagged OATH credentials gate CALCULATE on the same button.
            oath: OathApplet::new(serial_id, serial_hash, mkek_source, rng, presence),
            otp: OtpApplet::new(serial_id, serial_hash, mkek_source, rng, presence),
            // PIV reuses the OpenPGP user-presence trait, so the same presence
            // source drives its slot/management touch policies.
            piv: PivApplet::new(serial_id, serial_hash, mkek_source, rng, presence),
            // The recovery/provisioning interface: phy config, flash stats,
            // secure-boot status, session RTC, device-key attestation, reboot.
            // Registered last so the fast-path indices above stay valid.
            rescue: RescueApplet::new(
                serial_id,
                serial_hash,
                mkek_source,
                devk,
                rng,
                platform,
                presence,
                kv_total,
                flash_size,
            ),
            fido: crate::ccid_fido::FidoCcidApplet::new(
                fido_state,
                rng,
                presence,
                serial_id,
                serial_hash,
                mkek_source,
            ),
            enabled_caps: cfbk_devconf::read_enabled_caps(&mut fs.borrow_mut()),
            resp: [0; RESP_BUILD + 2],
        }
    }

    /// Reload the cached enabled-applications mask from flash — called after a
    /// config write flips [`cfbk_devconf::take_dev_conf_dirty`], so the next gated
    /// command sees the new set. Returns the reloaded mask.
    pub fn refresh_enabled(&mut self) -> u16 {
        self.enabled_caps = cfbk_devconf::read_enabled_caps(&mut self.fs.borrow_mut());
        self.enabled_caps
    }

    /// Whether the applet/transport guarded by capability bit `cap` is enabled.
    /// The worker consults this to gate the FIDO2 (CBOR) and U2F (MSG) transports.
    pub fn caps_enabled(&self, cap: u16) -> bool {
        cfbk_devconf::cap_enabled(self.enabled_caps, cap)
    }

    /// The `Dispatcher::set_enabled` index-mask derived from the current cap mask:
    /// bit `i` set → applet `i` (in `APPLET_CAPS` order) is selectable.
    fn applet_enable_mask(&self) -> u32 {
        if self.fs.borrow().storage_state() == cfbk_fs::storage::StorageState::Recovery {
            return 1 << 6;
        }
        let mut mask = 0u32;
        for (i, &cap) in APPLET_CAPS.iter().enumerate() {
            if cfbk_devconf::cap_enabled(self.enabled_caps, cap) {
                mask |= 1 << i;
            }
        }
        mask
    }

    /// Serve a YubiKey Management vendor command received over the CTAPHID
    /// interface (the worker routes `Kind::Vendor` here). `cmd` is the logical
    /// command number. Returns the response body in `self.resp`, or `None` for an
    /// unsupported command (the transport then replies `CTAPHID_ERROR`). This is
    /// the FIDO-transport twin of the CCID `INS_READ_CONFIG` / OTP slot 0x13 paths,
    /// so all three report the same caps/serial/version DeviceInfo.
    pub fn ctap_mgmt(&mut self, cmd: u8, _data: &[u8]) -> Option<&[u8]> {
        if self.fs.borrow().storage_state() == cfbk_fs::storage::StorageState::Recovery {
            return None;
        }
        match cmd {
            CTAP_READ_CONFIG => {
                let n = {
                    let mut res = ResBuf::new(&mut self.resp[..RESP_CAP]);
                    let mut fsb = self.fs.borrow_mut();
                    self.management.read_config(&mut *fsb, &mut res);
                    res.len()
                };
                Some(&self.resp[..n])
            }
            // DEFAULT build only: ykman's WRITE CONFIG over FIDO. The payload is
            // the DeviceConfig `get_bytes()` blob — a leading length byte then the
            // TLV — the same store CCID WRITE CONFIG / OTP-HID SET_DEVICE_INFO use,
            // so it round-trips into every READ CONFIG. Gated only by the lock, for
            // parity (a strict build never defines this arm; the write stays gated
            // elsewhere).
            #[cfg(not(feature = "strict-config"))]
            CTAP_WRITE_CONFIG => {
                if _data.is_empty() {
                    return None;
                }
                let len = _data[0] as usize;
                if 1 + len > _data.len() {
                    return None;
                }
                let ok = {
                    let mut fsb = self.fs.borrow_mut();
                    self.management
                        .persist_config(&mut *fsb, &_data[1..1 + len])
                        .is_ok()
                };
                // An empty body is the ykman-expected acknowledgement.
                if ok { Some(&self.resp[..0]) } else { None }
            }
            _ => None,
        }
    }

    /// Wipe the response buffer — it can hold a deciphered session key or other
    /// secrets after a dispatch. Called by the worker after the hand-off.
    pub fn scrub(&mut self) {
        use zeroize::Zeroize;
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

    /// Every applet and held response can carry authorization across a reset.
    /// Revoke them all on USB-wide reset or secure reboot, without a later SELECT.
    pub fn scrub_secrets(&mut self) {
        use zeroize::Zeroize;
        // Every field is named, so a new applet or buffer does not compile until its
        // wipe is decided; each applet is deselected, not only the selected one.
        let Self {
            fs,
            rng: _,
            hooks: _,
            disp,
            vendor,
            openpgp,
            management,
            oath,
            otp,
            piv,
            rescue,
            fido,
            enabled_caps: _,
            resp,
        } = self;
        let applets: [&mut dyn Applet<Fs<S>>; 8] =
            [vendor, openpgp, management, oath, otp, piv, rescue, fido];
        let mut fsb = fs.borrow_mut();
        for applet in applets {
            applet.deselect(&mut *fsb);
        }
        disp.clear_selection();
        disp.clear_pending();
        disp.clear_chaining();
        #[expect(
            clippy::disallowed_methods,
            reason = "the response buffer outlives dispatches; transport reset or secure reboot wipes it with every session"
        )]
        resp.zeroize();
    }

    /// Whether the applet that owns PIN reference `p2` is the one currently SELECTED
    /// and enabled.
    ///
    /// The CCID pinpad path had no gate at all: a bare `PC_to_RDR_Secure` painted the
    /// trusted display's PIN pad for up to 30 s with nothing selected and even with
    /// the target applet disabled by `ykman config usb --disable` — the capability
    /// check ran later, on the VERIFY, so it stopped the authentication and not the
    /// screen (audit run-36). Refusing here means the panel is never painted for a
    /// credential the host has not addressed.
    #[cfg(feature = "display")]
    pub fn pin_ref_ready(&self, p2: u8) -> bool {
        let idx = match p2 {
            cfbk_openpgp::consts::PW1_MODE81
            | cfbk_openpgp::consts::PW1_MODE82
            | cfbk_openpgp::consts::PW3_MODE83 => IDX_OPENPGP,
            cfbk_usb::secure_pin::PIV_PIN_P2 => IDX_PIV,
            _ => return false,
        };
        self.disp.current() == Some(idx) && self.caps_enabled(APPLET_CAPS[idx])
    }

    /// Drop any in-flight incoming command chain and held response remainder. Called
    /// before the out-of-band secure-PIN VERIFY dispatch so a host-initiated chaining
    /// latch cannot absorb the on-pad PIN as a chain segment (defence-in-depth beside
    /// `assemble_verify` forcing CLA 0x00). Only the trusted-display build has the
    /// on-device pad that reaches this path.
    #[cfg(feature = "display")]
    pub fn reset_chaining(&mut self) {
        self.disp.clear_chaining();
        self.disp.clear_pending();
    }

    /// Drop the selected applet's security status on an ICC power transition, so a
    /// `SCardDisconnect(SCARD_RESET_CARD)` really does force re-authentication
    /// instead of leaving a verified PIN for whoever connects next.
    pub fn reset_card(&mut self) {
        let mut applets: [&mut dyn Applet<Fs<S>>; 8] = [
            &mut self.vendor,
            &mut self.openpgp,
            &mut self.management,
            &mut self.oath,
            &mut self.otp,
            &mut self.piv,
            &mut self.rescue,
            &mut self.fido,
        ];
        let mut fsb = self.fs.borrow_mut();
        self.disp.reset_card(&mut applets, &mut *fsb);
    }

    /// USB-wide revocation cannot trust which applet the transport selected.
    pub fn reset_transport_session(&mut self) {
        self.scrub_secrets();
    }

    /// Whether this APDU only continues an answer already produced by an applet.
    pub fn continues_response(&self, raw: &[u8]) -> bool {
        Apdu::parse(raw).is_ok_and(|apdu| self.disp.continues_response(&apdu))
    }

    /// Dispatch one CCID APDU synchronously, returning the response APDU (body +
    /// SW1 SW2), or nothing for a class a YubiKey 5.8.0 does not pass on. On-card
    /// RSA keygen is run to completion inline (see module docs); everything else
    /// goes straight to the applet dispatcher.
    pub fn handle_apdu(&mut self, apdu: &[u8], now_ms: u64) -> &[u8] {
        // A YubiKey 5.8.0 answers such a class with an empty data block before any
        // application sees it, and nothing changes; a GET RESPONSE for a tail already
        // begun is still served, as the YubiKey serves one under `0C`.
        if let Ok(p) = Apdu::parse(apdu)
            && !p.is_served_over_ccid()
            && !(p.ins == INS_GET_RESPONSE && self.disp.response_owed())
        {
            return &self.resp[..0];
        }
        // The FIDO applet's context is the filesystem alone, like every other
        // applet's, so the two things it needs and cannot reach — the transport's
        // clock and the enabled-applications mask — are stamped on here, one
        // dispatch before they are read.
        self.fido.stamp(now_ms, self.enabled_caps);
        // FIDO runs here too, over the `FidoState` the CTAPHID handler shares, so the
        // panel's one-shot clientPIN signal is taken here as well: the token it ends
        // must not survive into the next command on either transport.
        crate::reset_token_on_local_pin_change(self.hooks, self.fido.state, self.rng);
        if self.hooks.borrow_mut().local_piv_changed() {
            self.piv.deselect(&mut *self.fs.borrow_mut());
            self.disp.clear_pending();
            self.disp.clear_chaining();
        }
        // CCID has no CTAPHID channel, so its FIDO commands run on the reserved id 0
        // (`cfbk_usb::ctaphid::CidAllocator` never hands it out): a credMgmt walk, a
        // getNextAssertion or an MSE key one transport opened is not continuable from it.
        const CCID_NO_CHANNEL: u32 = 0;
        self.fido.state.borrow_mut().channel = CCID_NO_CHANNEL;
        // The keygen fast paths bypass `Dispatcher::process`, so the class byte it
        // judges has to be judged ahead of them: a chaining segment is not a command
        // yet, and a secure-messaging class is refused. Falling through is what
        // answers both — measured on a YubiKey 5.7.4, `04 47 00 9A …` is `6E00`
        // where `00 47 …` is `6982`, and `10 47 …` is accumulated, never executed.
        let fast_cap = Apdu::parse(apdu)
            .ok()
            .filter(|_| self.fs.borrow().storage_state() == cfbk_fs::storage::StorageState::Ready)
            .filter(|p| !p.is_chaining() && !p.is_secure_messaging())
            // Nor one while a chain is open: the dispatcher joins it to that chain,
            // or refuses it `6883` as a YubiKey 5.8.0 does.
            .filter(|_| !self.disp.chain_open())
            .map(|p| p.frame_cap());
        // They also bypass the answer half of dispatch: the stale GET RESPONSE tail it
        // drops, and the frame cap it cuts the body at, which
        // `Dispatcher::chain_response` does for them.
        if let Some(cap) = fast_cap
            && let Some((sw, n)) = self.try_rsa_keygen(apdu)
        {
            let chaining = Applet::<Fs<S>>::response_chaining(&self.openpgp);
            return self.finish_fast_path(cap, chaining, sw, n);
        }
        if let Some(cap) = fast_cap
            && let Some((sw, n)) = self.try_piv_rsa_keygen(apdu)
        {
            let chaining = Applet::<Fs<S>>::response_chaining(&self.piv);
            return self.finish_fast_path(cap, chaining, sw, n);
        }
        // A disabled application's applet is invisible: a SELECT of it is 6A82 and a
        // command to it the 6D00 of no selection, so `ykman config usb --disable X`
        // really removes X over CCID, not just from the DeviceInfo report.
        // Refines `CfbKeyAdminSurface!DisabledAppletNeverDispatches` — SEC-ADM-004.
        self.disp.set_enabled(self.applet_enable_mask());
        let (sw, n) = {
            let mut res = ResBuf::new(&mut self.resp[..RESP_BUILD]);
            let mut applets: [&mut dyn Applet<Fs<S>>; 8] = [
                &mut self.vendor,
                &mut self.openpgp,
                &mut self.management,
                &mut self.oath,
                &mut self.otp,
                &mut self.piv,
                &mut self.rescue,
                &mut self.fido,
            ];
            let mut fsb = self.fs.borrow_mut();
            let sw = self.disp.process(apdu, &mut applets, &mut *fsb, &mut res);
            (sw, res.len())
        };
        // The FIDO applet spends clientPIN attempts here too, and the vendor and rescue
        // applets serve an ungated warm reboot on this same interface.
        crate::persist_pin_lock(self.hooks, self.fido.state);
        self.resp[n..n + 2].copy_from_slice(&sw.to_bytes());
        // A vendor (0x41) CBOR command over CCID persists EF_LED_CONF / EF_PHY like it
        // does over CTAPHID; re-apply the live LED block and any phy reboot the same way.
        crate::apply_vendor_config(self.hooks, self.fs, self.fido.state);
        &self.resp[..n + 2]
    }

    /// Run one keyboard-interface OTP frame command: the 64-byte `payload` is
    /// the APDU data, `slot_id` its P1. Returns the
    /// response body (with its length) and the refreshed 8-byte status frame. The
    /// configure / update / swap commands answer only with the status record on
    /// CCID, so over the frame protocol their body is suppressed (length 0) — the
    /// host reads the bumped sequence from the status frame instead.
    pub fn handle_otp_hid(
        &mut self,
        slot_id: u8,
        payload: &[u8; 64],
    ) -> ([u8; 64], usize, [u8; 8]) {
        if self.fs.borrow().storage_state() == cfbk_fs::storage::StorageState::Recovery {
            return ([0; 64], 0, [0; 8]);
        }
        // OTP disabled: the function slots (program/update/swap/challenge-response)
        // go inert, but the identify/config slots (serial, READ/WRITE CONFIG,
        // status) stay live so the host can still read DeviceInfo and re-enable OTP.
        if !self.caps_enabled(cfbk_devconf::CAP_OTP) && cfbk_otp::is_function_slot(slot_id) {
            let status = self.otp.hid_status_frame(&mut self.fs.borrow_mut());
            return ([0u8; 64], 0, status);
        }
        let mut body = [0u8; 64];
        let n = {
            let mut res = ResBuf::new(&mut body);
            let mut fsb = self.fs.borrow_mut();
            let sw = self.otp.process_hid(slot_id, payload, &mut *fsb, &mut res);
            let is_config = matches!(slot_id, 0x01 | 0x03 | 0x04 | 0x05 | 0x06);
            if sw == Sw::OK && !is_config {
                res.len()
            } else {
                0
            }
        };
        let status = {
            let mut fsb = self.fs.borrow_mut();
            self.otp.hid_status_frame(&mut *fsb)
        };
        (body, n, status)
    }

    /// The applet's 7-byte status record, for seeding the keyboard status frame at
    /// boot.
    pub fn otp_status_record(&mut self) -> [u8; 7] {
        let mut fsb = self.fs.borrow_mut();
        let f = self.otp.hid_status_frame(&mut *fsb);
        [f[1], f[2], f[3], f[4], f[5], f[6], f[7]]
    }

    /// Generate the typed ticket for a physical button press on `slot` (1 or 2),
    /// drawing the Yubico-OTP randomness from the TRNG and persisting any bumped
    /// counter. Returns the bytes to type and whether they are ASCII (to be
    /// keycode-mapped) or raw scancodes; `None` for an empty / challenge-response
    /// slot (nothing is typed).
    pub fn otp_button_ticket(
        &mut self,
        slot: u8,
        ts_secs: u32,
    ) -> Option<([u8; cfbk_otp::ticket::MAX_TICKET], usize, bool)> {
        if self.fs.borrow().storage_state() == cfbk_fs::storage::StorageState::Recovery {
            return None;
        }
        self.refresh_enabled();
        if !self.caps_enabled(cfbk_devconf::CAP_OTP) {
            return None; // OTP disabled — a button press types nothing.
        }
        let mut rnd = [0u8; 2];
        {
            let mut r = self.rng.borrow_mut();
            cfbk_sdk::Rng::fill(&mut *r, &mut rnd);
        }
        let mut out = [0u8; cfbk_otp::ticket::MAX_TICKET];
        let mut fsb = self.fs.borrow_mut();
        let (len, encode) = self
            .otp
            .button_ticket(slot, ts_secs, rnd, &mut *fsb, &mut out)?;
        Some((out, len, encode))
    }

    /// If `apdu` is an on-card RSA `GENERATE ASYMMETRIC KEY`, run the (slow) prime
    /// search + key store to completion and return the status and the body length
    /// in `self.resp`. Returns `None` for everything else (incl. EC generate, which
    /// the dispatcher handles inline) so the caller falls through to normal
    /// dispatch. The search is the board's ([`crate::Hooks::rsa_search`]) and
    /// blocks this task; the CCID transport streams time-extensions meanwhile.
    fn try_rsa_keygen(&mut self, apdu: &[u8]) -> Option<(Sw, usize)> {
        // The cap check closes the contrived window where OpenPGP was selected and
        // then disabled — the fast path bypasses the dispatcher's own gate.
        if self.disp.current() != Some(IDX_OPENPGP) || !self.caps_enabled(cfbk_devconf::CAP_OPENPGP)
        {
            return None;
        }
        let p = Apdu::parse(apdu).ok()?;
        if p.ins != INS_KEYPAIR_GEN || p.p1 != 0x80 {
            return None;
        }
        let (fid, nbits) =
            match self
                .openpgp
                .rsa_generate_params(&mut *self.fs.borrow_mut(), p.p1, p.p2, p.data)
            {
                // RSA slot: orchestrate the keygen here.
                Ok(Some(params)) => params,
                // EC slot (Ok(None)) or an error: let normal dispatch handle/report it.
                _ => return None,
            };
        // Both cores search; the worker blocks here while the interrupt executor
        // streams the CCID time-extensions (and the kbd/LED tasks run). A build
        // with no accelerator answers `None` and never reaches here — the applet's
        // own single-core path runs from normal dispatch instead.
        let key = {
            let mut rng = self.rng.borrow_mut();
            self.hooks.borrow_mut().rsa_search(nbits, &mut *rng)?
        };
        let Some(key) = key else {
            return Some((Sw::EXEC_ERROR, 0));
        };
        let (n, sw) = {
            let mut fsb = self.fs.borrow_mut();
            let mut rng = self.rng.borrow_mut();
            self.openpgp.rsa_generate_finish(
                &mut *fsb,
                &mut *rng,
                fid,
                &key,
                &mut self.resp[..RESP_CAP - 2],
            )
        };
        Some((sw, n))
    }

    /// The PIV twin of [`Self::try_rsa_keygen`]: PIV GENERATE (INS 0x47,
    /// P1 = 0x00) with an RSA algorithm runs its dual-core prime search here so
    /// the CCID transport can stream time-extensions. Validation errors fall
    /// through to normal dispatch for the right status word.
    fn try_piv_rsa_keygen(&mut self, apdu: &[u8]) -> Option<(Sw, usize)> {
        if self.disp.current() != Some(IDX_PIV) || !self.caps_enabled(cfbk_devconf::CAP_PIV) {
            return None;
        }
        let p = Apdu::parse(apdu).ok()?;
        if p.ins != cfbk_piv::INS_ASYM_KEYGEN || p.p1 != 0x00 {
            return None;
        }
        let (slot, nbits, pol) = {
            let mut fsb = self.fs.borrow_mut();
            self.piv
                .rsa_generate_params(&mut *fsb, p.p1, p.p2, p.data)?
        };
        // Same search as the OpenPGP arm above, and the same fall-through when
        // there is no accelerator to run it.
        let key = {
            let mut rng = self.rng.borrow_mut();
            self.hooks.borrow_mut().rsa_search(nbits, &mut *rng)?
        };
        let Some(key) = key else {
            return Some((Sw::EXEC_ERROR, 0));
        };
        let (n, sw) = {
            let mut fsb = self.fs.borrow_mut();
            let mut rng = self.rng.borrow_mut();
            self.piv.rsa_generate_finish(
                &mut *fsb,
                &mut *rng,
                slot,
                pol,
                &key,
                &mut self.resp[..RESP_CAP - 2],
            )
        };
        Some((sw, n))
    }

    /// A fast path's answer of `n` body bytes in `resp`, given the answer half of
    /// dispatch ([`Dispatcher::chain_response`]); the response APDU.
    fn finish_fast_path(&mut self, cap: usize, chaining: bool, sw: Sw, n: usize) -> &[u8] {
        let mut res = ResBuf::new(&mut self.resp[..RESP_CAP - 2]);
        res.commit(n);
        let sw = self.disp.chain_response(sw, cap, chaining, &mut res);
        let n = res.len();
        self.resp[n..n + 2].copy_from_slice(&sw.to_bytes());
        &self.resp[..n + 2]
    }
}

#[cfg(test)]
#[path = "ccid_tests.rs"]
mod tests;
