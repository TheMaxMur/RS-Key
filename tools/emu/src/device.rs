// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! The emulated device: one thread that owns the file system, the applet wiring
//! and the cross-message FIDO state, and answers one job at a time.
//!
//! The wiring is `cfbk-device` — the same `AppletHandler` and `CcidApplets` the
//! firmware runs, not a second implementation of them. What is left here is this
//! build's half: the store, the DRBG, the presence prompt, and the [`Hooks`] that
//! answer for hardware it does not have. The worker's own sequencing (refresh the
//! capability set when the dirty latch is up, run a queued reboot or wipe once the
//! response is out or on an idle pass) is mirrored from `firmware/src/worker.rs` and
//! is the one thing still written twice.
//!
//! The LED configuration is shared by the applets. The physical LED, core1
//! statistics, timing benches, the dual-core
//! RSA keygen accelerator (the applets' own single-core path runs instead) and the
//! watchdog register that carries the clientPIN soft lock across a warm reset.

use std::cell::{Cell, RefCell, RefMut};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
#[cfg(test)]
use std::sync::mpsc::RecvError;
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::time::Instant;

use cfbk_crypto::Device;
use cfbk_device::{AppletHandler, BootState, CcidApplets, Hooks};
use cfbk_fs::Fs;

use crate::platform::EmuPlatform;
use crate::presence::{EmuPresence, PresenceMode};
use crate::rng::EmuRng;
use crate::signals::{self, Signals};
use crate::store::EmuStore;

/// The OpenPGP AID's manufacturer field, chosen by the same rule the firmware
/// applies to its effective VID (`openpgp_mfr_for`): the Yubico identity is a
/// whole identity, not just an ATR, and a half-applied one would answer as two
/// different cards depending on which DO you read.
fn openpgp_mfr(yubico: bool) -> u16 {
    if yubico {
        cfbk_openpgp::consts::OPGP_MFR_YUBICO
    } else {
        cfbk_openpgp::consts::OPGP_MFR_UNMANAGED
    }
}

/// Both applet handlers see the same live settings and reboot request.
#[derive(Clone, Default)]
pub struct EmuVendorPlatform {
    reboot: Rc<Cell<bool>>,
    led: Rc<Cell<cfbk_led::LedConfig>>,
}

fn led_config(fs: &mut Fs<EmuStore>) -> cfbk_led::LedConfig {
    let mut cfg = cfbk_led::LedConfig {
        steady: false,
        status: [0, 1, 2, 3].map(cfbk_led::default_status),
    };
    let mut block = [0; cfbk_led::CONF_LEN];
    if let Some(len) = fs.read(cfbk_led::EF_LED_CONF, &mut block) {
        cfg.apply_block(&block[..len.min(cfbk_led::CONF_LEN)]);
    }
    cfg.enforce_touch_invariants();
    cfg
}

impl cfbk_vendor::Platform for EmuVendorPlatform {
    fn led_block(&self) -> Option<[u8; cfbk_led::CONF_LEN]> {
        Some(self.led.get().encode())
    }

    fn set_led(
        &mut self,
        status: u8,
        color: u8,
        brightness: u8,
        steady: bool,
        effect: Option<u8>,
        speed: Option<u8>,
    ) -> Option<[u8; cfbk_led::CONF_LEN]> {
        let mut cfg = self.led.get();
        let entry = cfg.status.get_mut(usize::from(status))?;
        entry.color = color;
        entry.brightness = brightness;
        entry.effect = effect.unwrap_or(entry.effect);
        entry.speed = speed.unwrap_or(entry.speed);
        cfg.steady = steady;
        cfg.enforce_touch_invariants();
        self.led.set(cfg);
        Some(cfg.encode())
    }

    fn request_reboot(&mut self, bootsel: bool) -> bool {
        if bootsel {
            return false;
        }
        self.reboot.set(true);
        true
    }
}

/// What `cfbk-device` reaches back into the board for. The emulator has none of
/// that hardware, so every method keeps the trait's default — except the warm
/// boot, which it *can* report, because a warm reboot is a thing it really does,
/// and the panel's PIN signal, which it can report on a `--display` run.
pub struct EmuHooks {
    warm: bool,
    led: Rc<Cell<cfbk_led::LedConfig>>,
    /// Set by `EmuDisplayHooks` when the panel re-keyed or refused the clientPIN.
    local_pin: Rc<Cell<bool>>,
    local_piv: Rc<Cell<bool>>,
}

impl Hooks<EmuStore> for EmuHooks {
    fn config_written(&mut self, fs: &mut Fs<EmuStore>) {
        self.led.set(led_config(fs));
    }

    /// Consumed once, exactly as the firmware swaps its `LOCAL_PIN_CHANGED`: the
    /// token dies before either transport's next FIDO command, not every later one.
    fn local_pin_changed(&mut self) -> bool {
        self.local_pin.replace(false)
    }

    fn local_piv_changed(&mut self) -> bool {
        self.local_piv.replace(false)
    }

    /// The phy record was rewritten. A real key re-enumerates under its new USB
    /// identity here; this one can only say so.
    fn request_reboot(&mut self) {
        eprintln!("emu: phy record written (a real device would re-enumerate now)");
    }

    fn boot_state(&mut self) -> BootState {
        // The soft lock stays default: there is no register here that survives a
        // reset, so every boot starts the PIN batch clean. A device carries it.
        BootState {
            warm: self.warm,
            ..BootState::default()
        }
    }
}

pub struct Config {
    pub store: Option<PathBuf>,
    pub presence: PresenceMode,
    /// Serve the trusted display in a window; presence becomes an on-screen hold.
    pub display: bool,
    pub seed: Option<Vec<u8>>,
    pub serial: [u8; 8],
    pub kv_total: u32,
    pub flash_size: u32,
    pub trace: bool,
    /// Raw JSONL security snapshots for the phase-4 refinement gate.
    pub security_trace: Option<PathBuf>,
    /// Present the Yubico identity: the USB VID/PID and descriptor strings over
    /// `--usbip`, the ATR, and the OpenPGP AID's manufacturer — as the
    /// `VIDPID=Yubikey5` build does. One identity or none: `ykman` finds a device
    /// by the Yubico VID and reads its PID out of the PC/SC reader name.
    pub yubico: bool,
    /// Cut the power after this many bytes of flash writes — `MockFlashBase`'s
    /// own injector, the same one the `power_cut` fuzz target arms.
    pub power_cut: Option<u32>,
}

/// One unit of work for the device thread.
pub enum Job {
    /// CTAPHID_CBOR: a CTAP2 message on channel `cid`.
    Cbor {
        cid: u32,
        data: Vec<u8>,
    },
    /// CTAPHID_MSG: a U2F APDU on channel `cid`.
    ///
    /// The channel is carried for the same reason [`Job::Cbor`] carries it: a U2F
    /// REGISTER or AUTHENTICATE waits for a touch, and only the owning channel's
    /// `CTAPHID_CANCEL` may end that wait (CTAP 2.1 §11.2.9.1.4).
    Msg {
        cid: u32,
        data: Vec<u8>,
    },
    /// A CTAPHID vendor command (the ykman Management read and write) on channel
    /// `cid`: arming the config lock waits for a touch its channel may cancel.
    Vendor {
        cid: u32,
        cmd: u8,
        data: Vec<u8>,
    },
    /// A CCID APDU.
    Apdu(Vec<u8>),
    Secure(Vec<u8>),
    /// One keyboard-interface OTP frame: `slot` is the command, `payload` its
    /// 64 bytes. Answers `status_frame(8) ‖ body` — one channel, and the status
    /// frame is fixed-width, so the split is unambiguous.
    OtpHid {
        slot: u8,
        payload: Vec<u8>,
    },
    /// The OTP applet's 7-byte status record, for seeding the idle status frame
    /// before the host's first poll.
    OtpStatus,
    /// CTAPHID_INIT: drop anything selected over the MSG transport.
    DeselectMsg,
    /// The card was reset (PC/SC would have re-powered it): drop the selected
    /// applet's security status, so a reconnect really does re-authenticate.
    ResetCard,
    BusReset,
    /// The device was unplugged and plugged back in.
    Replug(Unplug),
}

/// Who pulled the plug.
///
/// A board cannot tell the two apart — power is power — but the emulator has two
/// senders and only one of them is an operator: a USB/IP import is a *host*
/// action, and a host can repeat it as fast as it can open a socket.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Unplug {
    /// The harness's `OP_REPLUG`, which is a person pulling the key out.
    Operator,
    /// A USB/IP client attaching. Queued at TCP-connect rate if it wants to be.
    Host,
}

impl Job {
    /// Whether this is one of the sources `firmware/src/worker.rs`'s
    /// `host_request_pending` names — the set an on-panel modal yields to. That is
    /// every host-request source the worker races: the `REQ` transports **and** the
    /// keyboard interface's OTP frames, its separate `OTP_REQ`. The `CTAPHID_INIT`
    /// deselect is an atomic there and the tick is the worker's own, so neither is
    /// one; an operator's power cycle has no host behind it and is counted apart.
    /// The board's sixth `REQ` member, a CCID pinpad `Secure`, has no [`Job`] here
    /// — there is no pad to collect on — so it joins this set the day one appears.
    fn is_host_request(&self) -> bool {
        matches!(
            self,
            Job::Cbor { .. }
                | Job::Msg { .. }
                | Job::Vendor { .. }
                | Job::Apdu(_)
                | Job::Secure(_)
                | Job::BusReset
                | Job::ResetCard
                | Job::OtpHid { .. }
                | Job::Replug(Unplug::Host)
        )
    }
}

pub struct Req {
    pub job: Job,
    /// `None` means "no response" (an unsupported vendor command).
    pub reply: Sender<Option<Vec<u8>>>,
}

/// How many host requests are queued for the device thread but not picked up yet,
/// and whether an operator's power cycle is.
///
/// The board reads the same fact off `firmware/src/worker.rs`'s `REQ.signaled()`,
/// and an on-panel modal polls it to hand the parked worker its executor back
/// (`cfbk_display::Hooks::host_request_pending`). An `mpsc::Receiver` cannot be
/// peeked, so the count is kept by the queue itself rather than by each of the
/// four transports — a fifth one cannot forget what it never had to remember.
#[derive(Clone, Default)]
pub struct Queued {
    hosts: Arc<AtomicU32>,
    /// The operator's power cycle, counted apart: a board has no such job at all
    /// — an unplug is not a request, it is the power going away, and what it does
    /// to an open modal is end it at once. So the panel yields to this one without
    /// `UI_YIELD_FLOOR_MS`, which exists to stop a host *repeating* a command from
    /// holding the owner's screen shut. [`Unplug::Host`] is a host and is counted
    /// with them, floor and all.
    unplugs: Arc<AtomicU32>,
}

impl Queued {
    /// Is a host request waiting for the device thread?
    pub fn any(&self) -> bool {
        self.hosts.load(Ordering::Acquire) > 0
    }

    /// Is an operator's power cycle?
    pub fn unplug_pending(&self) -> bool {
        self.unplugs.load(Ordering::Acquire) > 0
    }

    /// Which count `job` belongs to, if either. One owner per job, so a modal
    /// cannot be told the same one twice.
    fn slot(&self, job: &Job) -> Option<&AtomicU32> {
        if job.is_host_request() {
            Some(&self.hosts)
        } else if matches!(job, Job::Replug(Unplug::Operator)) {
            Some(&self.unplugs)
        } else {
            None
        }
    }

    fn claim(&self, job: &Job) {
        if let Some(n) = self.slot(job) {
            n.fetch_add(1, Ordering::Release);
        }
    }

    /// Saturating: a release with nothing outstanding would wrap the count and
    /// leave every modal closing the moment it opened.
    fn release(&self, job: &Job) {
        if let Some(n) = self.slot(job) {
            let _ = n.try_update(Ordering::Release, Ordering::Acquire, |n| {
                Some(n.saturating_sub(1))
            });
        }
    }
}

/// What the panel and the worker hold jointly, where a board has globals: the local-PIN
/// event (`firmware/src/handler.rs`'s `LOCAL_PIN_CHANGED`), the one attach clock both stamp
/// audit entries with (`crate::usb_attach`) and the reboot queue (`firmware/src/vendor.rs`).
#[derive(Clone)]
pub struct PanelLinks {
    pub local_pin: Rc<Cell<bool>>,
    pub local_piv: Rc<Cell<bool>>,
    pub attach: Rc<Cell<Instant>>,
    /// A reboot the panel queued for the worker; `Some(true)` asks for BOOTSEL.
    pub reboot: Rc<Cell<Option<bool>>>,
}

impl Default for PanelLinks {
    fn default() -> Self {
        Self {
            local_pin: Rc::new(Cell::new(false)),
            local_piv: Rc::new(Cell::new(false)),
            attach: Rc::new(Cell::new(Instant::now())),
            reboot: Rc::new(Cell::new(None)),
        }
    }
}

/// The transports' end of the device thread's queue.
#[derive(Clone)]
pub struct Jobs {
    tx: Sender<Req>,
    queued: Queued,
}

impl Jobs {
    /// Queue `job`, to be answered on `reply`. `Err` once the device thread is
    /// gone, which is the only way a send fails.
    pub fn send(&self, job: Job, reply: Sender<Option<Vec<u8>>>) -> Result<(), ()> {
        self.queued.claim(&job);
        // The refused send hands the job back, so the release is the same claim
        // undone rather than a second reading of what was counted.
        self.tx
            .send(Req { job, reply })
            .map_err(|e| self.queued.release(&e.0.job))
    }
}

/// The device thread's end.
pub struct JobSource {
    rx: Receiver<Req>,
    queued: Queued,
}

impl JobSource {
    /// The next queued job, if one is waiting.
    pub fn try_next(&self) -> Result<Req, TryRecvError> {
        self.rx.try_recv().map(|req| self.took(req))
    }

    /// The next queued job, waiting for one. The device loop uses
    /// [`Self::try_next`] because it has a panel loop to interleave with; a
    /// transport's own test has nothing to do between jobs and blocks instead.
    #[cfg(test)]
    pub fn next(&self) -> Result<Req, RecvError> {
        self.rx.recv().map(|req| self.took(req))
    }

    /// Taking a job drops its claim on [`Queued`] — the pickup that clears `REQ`
    /// on the board.
    fn took(&self, req: Req) -> Req {
        self.queued.release(&req.job);
        req
    }

    pub fn queued(&self) -> Queued {
        self.queued.clone()
    }
}

/// The two ends of the device thread's queue, sharing one [`Queued`]. There is no
/// other way to build either, which is what makes the count structural rather than
/// a convention every transport has to keep.
pub fn job_queue() -> (Jobs, JobSource) {
    let (tx, rx) = std::sync::mpsc::channel();
    let queued = Queued::default();
    (
        Jobs {
            tx,
            queued: queued.clone(),
        },
        JobSource { rx, queued },
    )
}

/// Build the device and answer jobs until every sender is gone.
///
/// Everything lives in this one frame because the applets borrow the `RefCell`s
/// for their whole life — the same shape `firmware`'s worker has, for the same
/// reason.
pub fn run(
    cfg: Config,
    jobs: JobSource,
    signals: Arc<Signals>,
    lines: Option<Receiver<String>>,
    taps: Option<crate::taps::TapPad>,
    socket: Option<std::path::PathBuf>,
) {
    let store = match crate::store::open(cfg.store.clone(), cfg.power_cut, &cfg.serial) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("emu: cannot mount the flash image: {e}");
            return;
        }
    };
    // `Box::leak`, not a local: `AppletHandler` requires `PR: 'static`, and the
    // display's `TouchPresence` borrows the store and the DRBG — so those must
    // outlive it. `firmware` reaches the same place with `StaticCell`; either way
    // the process owns them for its whole life.
    let fs: &'static RefCell<Fs<crate::store::EmuStore>> =
        Box::leak(Box::new(RefCell::new(Fs::new(store))));
    let rng: &'static RefCell<EmuRng> = Box::leak(Box::new(RefCell::new(match &cfg.seed {
        Some(s) => EmuRng::from_seed(s),
        None => match EmuRng::from_os() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("emu: no OS entropy: {e}");
                return;
            }
        },
    })));

    // The presence backend is the one thing the two builds disagree about, and it
    // is a *type*, not a value — so the split is here and everything below is
    // generic over it. With `--display` it is the trusted screen in a window,
    // driven by the same `cfbk_display` flow the board runs.
    let seconds = cfbk_phy::load(&mut fs.borrow_mut())
        .and_then(|p| p.presence_timeout)
        .unwrap_or(0);
    if cfg.display {
        let (mut parts, quit) = crate::display::open(taps, jobs.queued(), signals.clone(), socket);
        let _ = quit;
        let timing = cfbk_device::presence::Arbiter::new();
        timing.set_timeout_secs(seconds);
        cfbk_display::Hooks::set_presence_timeout_ms(&mut parts.hooks, timing.timeout_ms());
        serve_display(cfg, jobs, signals, fs, rng, parts);
    } else {
        let presence = RefCell::new(EmuPresence::new(cfg.presence, lines, signals.clone()));
        presence.borrow().arbiter.set_timeout_secs(seconds);
        let links = PanelLinks::default();
        crate::park::block_on(serve(cfg, jobs, signals, links, fs, rng, &presence));
    }
}

/// The `--display` build's wiring: the panel's own loop and the host's, on one
/// executor — the same shape the firmware has, and the reason neither needs a
/// lock: they only ever interleave where the other is not holding a borrow.
///
/// Generic over the panel and the pad because that is what the emulator's own
/// tests substitute (a recording panel, a scripted finger) — the wiring itself,
/// including the `EmuDisplayHooks` → `EmuHooks` PIN signal, stays the one a
/// `--display` run uses.
pub fn serve_display<P, T>(
    cfg: Config,
    jobs: JobSource,
    signals: Arc<Signals>,
    fs: &'static RefCell<Fs<crate::store::EmuStore>>,
    rng: &'static RefCell<EmuRng>,
    parts: crate::display::PanelParts<P, T>,
) where
    P: cfbk_ui::scene::FrameTarget + 'static,
    T: cfbk_display::TouchPad + 'static,
{
    // Read off the hooks, not passed in beside them: the panel and the worker must
    // hold one pair, and two that do not match fail nothing.
    let links = parts.hooks.links();
    let pump = parts.hooks.panel_pump();
    let keys = Box::leak(Box::new(cfbk_display::DeviceKeys {
        serial_id: cfg.serial,
        serial_hash: cfbk_crypto::sha256(&cfg.serial),
        mkek_source: None,
    }));
    // The panel's own screens get the cells; the presence backend gets the `Ui` alone.
    let cells = cfbk_display::Parked::new(fs, keys, rng);
    let ui = Box::leak(Box::new(RefCell::new(cfbk_display::Ui::new(
        parts.panel,
        parts.touch,
        parts.hooks,
        cfbk_display::DeviceInfo {
            version: crate::bcd::BCD_DEVICE,
            chipid: u64::from_le_bytes(cfg.serial),
        },
        cells,
    ))));
    let presence = RefCell::new(cfbk_display::TouchPresence::new(ui));
    crate::park::block_on(embassy_futures::select::select3(
        cfbk_display::status_loop(ui, cells),
        serve(cfg, jobs, signals, links, fs, rng, &presence),
        pump,
    ));
}

/// Everything downstream of the presence backend, generic over it.
///
/// Async, and polling rather than blocking on the channel, so the trusted
/// display's ambient loop can share this thread the way `status_task` shares the
/// firmware's thread executor — two futures, one executor, interleaving at each
/// other's await points.
async fn serve<PR: crate::pinpad::Pad + 'static>(
    cfg: Config,
    jobs: JobSource,
    signals: Arc<Signals>,
    links: PanelLinks,
    fs: &'static RefCell<Fs<crate::store::EmuStore>>,
    rng: &'static RefCell<EmuRng>,
    presence: &RefCell<PR>,
) {
    #[cfg(not(feature = "security-trace"))]
    if cfg.security_trace.is_some() {
        eprintln!("emu: --security-trace requires --features security-trace");
        return;
    }
    #[cfg(feature = "security-trace")]
    let mut security_trace = match cfg.security_trace.as_ref() {
        Some(path) => match crate::security_trace::Writer::open(path) {
            Ok(writer) => Some(writer),
            Err(error) => {
                eprintln!(
                    "emu: cannot open security trace {}: {error}",
                    path.display()
                );
                return;
            }
        },
        None => None,
    };
    let platform = RefCell::new(EmuPlatform::new());

    let serial_id = cfg.serial;
    let serial_hash = cfbk_crypto::sha256(&serial_id);
    // No OTP block and no device key: an emulator has no fuses to hold them, so
    // records are sealed under the chip-serial-only root — the same context a
    // device that has never been provisioned uses.
    let mkek_source: Option<cfbk_crypto::FusedKey> = None;
    let devk_source: Option<cfbk_crypto::FusedKey> = None;
    let dev = || Device {
        serial_hash: &serial_hash,
        serial_id: &serial_id,
        otp_key: None,
        latched: false,
    };

    let mut fido_state = cfbk_fido::FidoState::new();
    // `main.rs`'s boot block in its order, at process start, replug and warm reboot
    // alike. The seal migrations are no-ops without an OTP root; `scan_files` lays
    // down the OpenPGP DOs, without which SELECT succeeds over an empty PW-status DO.
    let boot_block = || {
        let mut fsb = rescan(fs);
        if fsb.storage_state() == cfbk_fs::storage::StorageState::Recovery {
            return Ok(());
        }
        let mut rngb = rng.borrow_mut();
        let _ = cfbk_fido::seed::migrate_keydev_boot(&dev(), &mut fsb);
        cfbk_rescue::keydev::migrate_kbase(&dev(), &mut fsb, &mut *rngb);
        cfbk_piv::migrate_kbase(&dev(), &mut fsb, &mut *rngb);
        cfbk_oath::migrate_seal(&dev(), &mut fsb, &mut *rngb);
        cfbk_otp::migrate_seal(&dev(), &mut fsb, &mut *rngb);
        cfbk_fido::credential::migrate_rp_seal(&dev(), &mut fsb);
        let seeded = cfbk_fido::seed::ensure_seed(&dev(), &mut fsb, &mut *rngb);
        let _ = cfbk_openpgp::scan_files(&dev(), &mut fsb, &mut *rngb);
        let _ = cfbk_devconf::scrub_legacy_lock(&mut fsb);
        let _ = cfbk_fido::credmgmt::settle_rp_records(&mut fsb);
        seeded
    };
    if let Err(e) = boot_block() {
        eprintln!("emu: cannot provision the device seed: {e:?}");
        return;
    }
    fido_state.ensure_initialized(&mut *rng.borrow_mut());

    // The wiring itself: the same two handlers `firmware`'s worker owns. One vendor
    // platform handle, cloned into both, because the reboot they queue is the same
    // device's — one static there, one `Rc<Cell>` here.
    let vendor_platform = EmuVendorPlatform::default();
    vendor_platform.led.set(led_config(&mut fs.borrow_mut()));
    let hooks = RefCell::new(EmuHooks {
        led: vendor_platform.led.clone(),
        warm: false,
        local_pin: links.local_pin,
        local_piv: links.local_piv,
    });
    let reboot_requested = vendor_platform.reboot.clone();
    // One FIDO session state for the whole device, as the firmware worker holds it:
    // the CTAPHID handler and the CCID FIDO applet borrow the same cell.
    let fido_state = RefCell::new(cfbk_fido::FidoState::new());
    let mut ctap = AppletHandler::new(
        fs,
        rng,
        &hooks,
        presence,
        &fido_state,
        vendor_platform.clone(),
        serial_id,
        serial_hash,
        mkek_source,
        devk_source,
    );
    let mut ccid = CcidApplets::new(
        fs,
        rng,
        &hooks,
        presence,
        &fido_state,
        &platform,
        vendor_platform.clone(),
        serial_id,
        serial_hash,
        mkek_source,
        devk_source,
        cfg.kv_total,
        cfg.flash_size,
        openpgp_mfr(cfg.yubico),
    );

    // Time is measured from the USB *attach*, not from process start: the CTAP 2.1
    // §6.6 reset window a host has to hit runs from the moment the device could
    // answer at all, so a replug has to restart it (`usb_attach::elapsed_ms`).
    links.attach.set(Instant::now());

    // A named key may be stopped as soon as the owner receives this line.
    // Wait for applet initialization even when the USB thread is ready first.
    if std::env::var_os("CFBK_EMU_OWNED").is_some()
        && std::env::var_os("CFBK_EMU_OWNER_BUS").is_some()
    {
        println!("!{}", crate::native_info::identity());
    }
    eprintln!("emu: device ready — serial {}", hex(&serial_id));

    // Which channel the last CTAPHID_MSG came in on, as `firmware/src/worker.rs`
    // keeps it: the MSG applet selection is one global for every channel, so a
    // change of channel has to drop it (audit run-34 #27).
    let mut last_msg_cid: Option<u32> = None;
    // Whether the last pass answered a job, so what that job queued runs before the next one.
    let mut answered = false;
    let mut clicks = cfbk_device::click::Clicks::new();

    loop {
        let next = jobs.try_next();
        // A queued reboot is taken after an answer or on an idle pass, never ahead of a
        // waiting request: a board's worker takes it after each transport request and on its
        // idle tick, and a request already waiting beats that tick.
        if std::mem::take(&mut answered) || matches!(next, Err(TryRecvError::Empty)) {
            let rescue_reboot = platform.borrow_mut().reboot_requested.take();
            if let Some(true) = rescue_reboot {
                eprintln!("emu: host asked for BOOTSEL; there is no bootloader to fall into");
            }
            let panel_reboot = links.reboot.take();
            if let Some(true) = panel_reboot {
                eprintln!("emu: the panel asked for BOOTSEL; there is no bootloader to fall into");
            }
            // A warm reboot drops RAM state and leaves the attach clock alone: only a power
            // cycle reopens the §6.6 window, which is the distinction `Job::Replug` carries.
            if reboot_requested.replace(false)
                || rescue_reboot == Some(false)
                || panel_reboot == Some(false)
            {
                let _ = boot_block();
                vendor_platform.led.set(led_config(&mut fs.borrow_mut()));
                hooks.borrow_mut().warm = true;
                ctap = AppletHandler::new(
                    fs,
                    rng,
                    &hooks,
                    presence,
                    &fido_state,
                    vendor_platform.clone(),
                    serial_id,
                    serial_hash,
                    mkek_source,
                    devk_source,
                );
                // Every applet afresh, as a boot builds them: one that had provisioned its
                // files already would skip that after a wipe (PIV answered `6A88`).
                ccid = CcidApplets::new(
                    fs,
                    rng,
                    &hooks,
                    presence,
                    &fido_state,
                    &platform,
                    vendor_platform.clone(),
                    serial_id,
                    serial_hash,
                    mkek_source,
                    devk_source,
                    cfg.kv_total,
                    cfg.flash_size,
                    openpgp_mfr(cfg.yubico),
                );
                last_msg_cid = None;
                eprintln!("emu: warm reboot — RAM state dropped, the reset window stays shut");
            }
        }
        let req = match next {
            Ok(req) => req,
            // Nothing queued: yield, so a display loop selected against this one
            // gets to run. 1 ms keeps the socket latency invisible.
            Err(TryRecvError::Empty) => {
                if crate::button::enabled() {
                    let pressed = crate::button::level();
                    if crate::button::cancelled() {
                        clicks.consumed_by_ceremony(pressed);
                    }
                    let now = links.attach.get().elapsed().as_millis() as u64;
                    if let Some(slot) = clicks.tick(now, pressed) {
                        crate::otp_kbd::gesture(|| {
                            ccid.otp_button_ticket(slot, (now / 1000) as u32)
                        });
                    }
                }
                embassy_time::Timer::after_millis(1).await;
                continue;
            }
            Err(TryRecvError::Disconnected) => break,
        };
        let now_ms = links.attach.get().elapsed().as_millis() as u64;
        // Whose a touch wait this job starts would be. One presence backend serves
        // every transport, so without this the FIDO keepalive and the OTP status
        // frame both announce whichever wait is running — `firmware/src/worker.rs`
        // sets the same scope per job kind, for the same reason.
        signals.set_wait_scope(match req.job {
            Job::Cbor { .. } | Job::Msg { .. } | Job::Vendor { .. } => signals::SCOPE_FIDO,
            Job::Apdu(_) | Job::Secure(_) | Job::ResetCard => signals::SCOPE_CCID,
            Job::OtpHid { .. } => signals::SCOPE_OTP,
            Job::OtpStatus | Job::DeselectMsg | Job::BusReset | Job::Replug(_) => {
                signals::SCOPE_NONE
            }
        });
        let out = match req.job {
            Job::Cbor { cid, data } => {
                #[cfg(feature = "security-trace")]
                let trace_pre = if security_trace.is_some() {
                    Some((
                        ctap.security_trace_snapshot(),
                        ctap.security_trace_abstract_token(),
                    ))
                } else {
                    None
                };
                signals.begin(cid);
                let body = ctap.handle_cbor(cid, &data, now_ms).to_vec();
                signals.end();
                #[cfg(feature = "security-trace")]
                if let (Some(writer), Some((pre, abstract_pre))) =
                    (security_trace.as_mut(), trace_pre)
                {
                    let post = ctap.security_trace_snapshot();
                    let abstract_post = ctap.security_trace_abstract_token();
                    if let Err(error) = writer.record(
                        now_ms,
                        cid,
                        data.first().copied().unwrap_or(0),
                        body.first().copied().unwrap_or(0),
                        ctap.security_trace_builtin_uv(),
                        request_record(&data),
                        pre,
                        post,
                        abstract_pre,
                        abstract_post,
                    ) {
                        eprintln!("emu: cannot write security trace: {error}");
                        return;
                    }
                }
                // The response buffer can hold a PIN token; the device scrubs it
                // once the worker has handed the bytes off, so do it here.
                ctap.scrub();
                if cfg.trace {
                    eprintln!(
                        "emu: cbor cmd={:#04x} ({} B) -> status={:#04x} ({} B) @{now_ms} ms",
                        data.first().copied().unwrap_or(0),
                        data.len(),
                        body.first().copied().unwrap_or(0),
                        body.len()
                    );
                }
                Some(body)
            }
            Job::Msg { cid, data } => {
                // U2F has no SELECT of its own, so without this another process's
                // SELECT of the vendor AID sends this one's REGISTER to
                // `INS_INCREMENT`. The two transports share one id space, though,
                // so a socket channel and a USB/IP one can still collide (E302).
                if last_msg_cid.replace(cid) != Some(cid) {
                    ctap.deselect_msg();
                }
                signals.begin(cid);
                let body = ctap.handle_msg(&data, now_ms).to_vec();
                signals.end();
                ctap.scrub();
                Some(body)
            }
            // Bracketed as CBOR and MSG are: arming the config lock over `0x43`
            // waits for a touch, which only this channel's CANCEL may end.
            Job::Vendor { cid, cmd, data } => {
                signals.begin(cid);
                let body = ccid.ctap_mgmt(cmd, &data).map(<[u8]>::to_vec);
                signals.end();
                ccid.scrub();
                body
            }
            Job::Secure(data) => {
                let body = crate::pinpad::verify(&data, &mut ccid, presence, now_ms);
                ccid.scrub();
                Some(body)
            }
            Job::Apdu(data) => {
                let body = ccid.handle_apdu(&data, now_ms).to_vec();
                ccid.scrub();
                if cfg.trace {
                    match body.as_slice() {
                        [rest @ .., sw1, sw2] => eprintln!(
                            "emu: apdu {} B -> sw={sw1:02x}{sw2:02x} ({} B)",
                            data.len(),
                            rest.len()
                        ),
                        _ => eprintln!("emu: apdu {} B -> no answer", data.len()),
                    }
                }
                Some(body)
            }
            Job::OtpHid { slot, payload } => {
                let mut p = [0u8; 64];
                let n = payload.len().min(64);
                p[..n].copy_from_slice(&payload[..n]);
                let (body, len, status) = ccid.handle_otp_hid(slot, &p);
                ccid.scrub();
                let mut out = status.to_vec();
                out.extend_from_slice(&body[..len]);
                if cfg.trace {
                    eprintln!("emu: otp frame slot={slot:#04x} -> {len} B + status");
                }
                Some(out)
            }
            Job::OtpStatus => Some(ccid.otp_status_record().to_vec()),
            Job::DeselectMsg => {
                ctap.deselect_msg();
                Some(Vec::new())
            }
            Job::BusReset => {
                ccid.reset_transport_session();
                ctap.reset_transport_session();
                Some(Vec::new())
            }
            Job::ResetCard => {
                ccid.reset_card();
                Some(Vec::new())
            }
            // A power cycle: the store is flash and survives, everything in RAM
            // does not, and the attach clock restarts — which is what reopens the
            // §6.6 reset window that a warm reboot deliberately does not.
            Job::Replug(_) => {
                // A power cycle moves security state outside any CBOR boundary, so
                // the trace has to carry it or the replay sees a discontinuity it
                // cannot explain — and `PowerCut` is a model action either way.
                #[cfg(feature = "security-trace")]
                let trace_pre = security_trace.as_ref().map(|_| {
                    (
                        ctap.security_trace_snapshot(),
                        ctap.security_trace_abstract_token(),
                    )
                });
                ccid.reset_card();
                // `main.rs` ignores a failed `ensure_seed` too: the next command
                // answers for whatever store the boot left.
                let _ = boot_block();
                vendor_platform.led.set(led_config(&mut fs.borrow_mut()));
                hooks.borrow_mut().warm = false;
                ctap = AppletHandler::new(
                    fs,
                    rng,
                    &hooks,
                    presence,
                    &fido_state,
                    vendor_platform.clone(),
                    serial_id,
                    serial_hash,
                    mkek_source,
                    devk_source,
                );
                ccid.refresh_enabled();
                last_msg_cid = None;
                links.attach.set(Instant::now());
                #[cfg(feature = "security-trace")]
                if let (Some(writer), Some((pre, abstract_pre))) =
                    (security_trace.as_mut(), trace_pre)
                    && let Err(error) = writer.record(
                        now_ms,
                        0,
                        crate::security_trace::POWER_CYCLE,
                        0,
                        ctap.security_trace_builtin_uv(),
                        crate::security_trace::RequestRecord::Silent,
                        pre,
                        ctap.security_trace_snapshot(),
                        abstract_pre,
                        ctap.security_trace_abstract_token(),
                    )
                {
                    eprintln!("emu: cannot write security trace: {error}");
                    return;
                }
                eprintln!("emu: replugged — fresh session, reset window open");
                Some(Vec::new())
            }
        };
        clicks.consumed_by_ceremony(crate::button::level());
        // Nothing is in flight again, so a wait started from here on is an on-panel
        // flow, which no host may claim or cancel. `firmware/src/worker.rs` lowers
        // the scope at the same point and for the same reason.
        signals.set_wait_scope(signals::SCOPE_NONE);
        // A disconnected client is not an error: it just stopped listening.
        let _ = req.reply.send(out);
        answered = true;

        // The worker's own sequencing, mirrored: a config write flips the dirty
        // latch and every gate has to see the new set before the next request.
        if cfbk_devconf::take_dev_conf_dirty() {
            ccid.refresh_enabled();
        }
    }
}

/// The store with its in-RAM file index rebuilt, as `main.rs` does before anything reads
/// flash. Reads by FID reach flash either way, but without the index every slot bitmap
/// reads empty: resident credentials and OATH entries enumerate as absent and lose their slots.
fn rescan(fs: &RefCell<Fs<EmuStore>>) -> RefMut<'_, Fs<EmuStore>> {
    let mut store = fs.borrow_mut();
    store.scan();
    store
}

/// What the phase-4 replay reads out of a request, taken from the applet's own
/// parser in every case. `Silent` for a command it reads nothing from, and for a
/// body the device itself would refuse to decode — a request that never parsed
/// has no answer to predict.
#[cfg(feature = "security-trace")]
fn request_record(data: &[u8]) -> crate::security_trace::RequestRecord {
    use crate::security_trace::{RequestFlags, RequestRecord};
    let Some((&cmd, params)) = data.split_first() else {
        return RequestRecord::Silent;
    };
    match cmd {
        cfbk_fido::consts::CTAP_MAKE_CREDENTIAL => {
            match cfbk_fido::makecredential::assurance::trace_request_flags(params) {
                Some((rk, pin_uv_auth)) => {
                    RequestRecord::MakeCredential(RequestFlags { rk, pin_uv_auth })
                }
                None => RequestRecord::Silent,
            }
        }
        cfbk_fido::consts::CTAP_CLIENT_PIN => {
            match cfbk_fido::clientpin::assurance::trace_subcommand(params) {
                Some(sub) => RequestRecord::ClientPin(sub),
                None => RequestRecord::Silent,
            }
        }
        _ => RequestRecord::Silent,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
#[path = "device_tests.rs"]
mod tests;
