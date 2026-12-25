// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! The trusted display, in a window.
//!
//! [`cfbk_display`] holds the flow — which screen is shown when, and what a tap on
//! it does — generic over the panel and the touch controller. The firmware fills
//! those in with an ST7789 and a touch controller; here they are an SDL2 window and a mouse.
//! Nothing in between is re-implemented: the pixels come from the same
//! `cfbk_ui::render` the board runs, and a click enters the flow through the same
//! `TouchPad::read` a finger does.
//!
//! Level, not edges. A real panel reports contact *continuously* while touched,
//! which is what the flow's debounce and its 800 ms hold-to-approve are built on,
//! so `Touch::read` reports the mouse button as held rather than as a click
//! event — press, hold, release maps onto press, hold, lift.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use crate::device::{PanelLinks, Queued};
use crate::signals::Signals;
use crate::taps::TapPad;

use embedded_graphics::geometry::{Dimensions, Point as EgPoint, Size};
use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::Rectangle;
use embedded_graphics_simulator::SimulatorDisplay;
#[cfg(feature = "raw-sdl")]
use embedded_graphics_simulator::sdl2::{Keycode, MouseButton};
#[cfg(feature = "raw-sdl")]
use embedded_graphics_simulator::{OutputSettingsBuilder, SimulatorEvent, Window};

/// How much bigger than the panel the window is drawn. 240×320 is postage-stamp
/// sized on a modern display, and the point of this window is that a person can
/// read the relying party on it.
#[cfg(feature = "raw-sdl")]
const SCALE: u32 = 2;

/// How often the on-panel RSA search pushes the panel to the window.
///
/// `cfbk_display` turns its arc at its own (crate-private) `KEYGEN_SPIN_MS` = 100 ms,
/// so a faster push uploads pixels that did not change — and at the ~630 candidates
/// a second measured here, [`Presenter::present`]'s per-pixel dim path would cost
/// more than the search it is drawing.
const SPIN_PRESENT_MS: u64 = 100;

/// The panel, shared between the flow (which draws into it) and the window (which
/// shows it). `Ui` takes its panel by value, so the two ends share one buffer
/// through this handle rather than one of them owning it.
#[derive(Clone)]
pub struct Panel(Rc<RefCell<SimulatorDisplay<Rgb565>>>);

impl Panel {
    fn new() -> Self {
        Self(Rc::new(RefCell::new(SimulatorDisplay::new(Size::new(
            cfbk_ui::PANEL_W as u32,
            cfbk_ui::PANEL_H as u32,
        )))))
    }
}

impl Dimensions for Panel {
    fn bounding_box(&self) -> Rectangle {
        self.0.borrow().bounding_box()
    }
}

impl cfbk_ui::theme::Themed for Panel {}
impl DrawTarget for Panel {
    type Color = Rgb565;
    type Error = core::convert::Infallible;

    fn draw_iter<I: IntoIterator<Item = Pixel<Rgb565>>>(
        &mut self,
        pixels: I,
    ) -> Result<(), Self::Error> {
        self.0.borrow_mut().draw_iter(pixels)
    }

    fn fill_contiguous<I: IntoIterator<Item = Rgb565>>(
        &mut self,
        area: &Rectangle,
        colors: I,
    ) -> Result<(), Self::Error> {
        self.0.borrow_mut().fill_contiguous(area, colors)
    }

    fn fill_solid(&mut self, area: &Rectangle, color: Rgb565) -> Result<(), Self::Error> {
        self.0.borrow_mut().fill_solid(area, color)
    }

    fn clear(&mut self, color: Rgb565) -> Result<(), Self::Error> {
        self.0.borrow_mut().clear(color)
    }
}

impl cfbk_ui::scene::FrameTarget for Panel {
    fn damage_key(&self) -> cfbk_ui::scene::DamageKey {
        [0x0123_4567_89AB_CDEF, 0xFEDC_BA98_7654_3210]
    }

    fn present_scene(&mut self, scene: &cfbk_ui::scene::Scene) -> bool {
        scene.replay(self).is_ok()
    }
}

/// The window, the buffer it shows and the backlight it shows it at.
///
/// Held apart from [`Touch`] and shared, because the panel is a *buffer* here
/// where a board's is the glass: nothing the flow paints is visible until this
/// pushes it. Anything that paints during a span the pad is not polled in —
/// the RSA prime search — has to reach this or the window stays on the screen
/// before it.
struct Presenter {
    #[cfg(feature = "raw-sdl")]
    win: Option<Window>,
    remote: Option<crate::surface::Remote>,
    panel: Panel,
    /// The backlight the flow has asked for. There is no lamp to dim, so the
    /// pixels are scaled by it on the way to the window instead — otherwise the
    /// brightness setting is a number that changes nothing you can see, and
    /// display sleep looks identical to a black screen.
    duty: Rc<Cell<u16>>,
}

impl Presenter {
    /// Open the window and hand back its two ends: the pad that pumps it, and the
    /// handle anything painting outside a pad poll pushes it with. Minted together
    /// because a `Touch` pumping one window while the search pushes another fails
    /// nothing — it just restores E193, quietly.
    fn split(
        panel: Panel,
        duty: Rc<Cell<u16>>,
        quit: Rc<Cell<bool>>,
        wake: Rc<Cell<bool>>,
        taps: Option<TapPad>,
        remote: Option<crate::surface::Remote>,
    ) -> (Touch, Repaint) {
        #[cfg(feature = "raw-sdl")]
        let out = OutputSettingsBuilder::new().scale(SCALE).build();
        let view = Rc::new(RefCell::new(Self {
            #[cfg(feature = "raw-sdl")]
            win: remote.is_none().then(|| Window::new("cfb-Key", &out)),
            remote,
            panel,
            duty,
        }));
        #[cfg(not(feature = "raw-sdl"))]
        let _ = (quit, wake);
        let touch = Touch {
            view: view.clone(),
            held: None,
            #[cfg(feature = "raw-sdl")]
            quit,
            #[cfg(feature = "raw-sdl")]
            wake,
            taps,
        };
        (touch, Rc::new(move || view.borrow_mut().present()))
    }

    /// Push the panel to the window, scaled by the backlight.
    fn present(&mut self) {
        let duty = self.duty.get();
        {
            if let Some(remote) = &mut self.remote {
                remote.refresh(duty, || {
                    let src = self.panel.0.borrow();
                    let mut pixels = String::with_capacity(240 * 320 * 4);
                    for y in 0..cfbk_ui::PANEL_H as i32 {
                        for x in 0..cfbk_ui::PANEL_W as i32 {
                            use std::fmt::Write;
                            let value = src.get_pixel(EgPoint::new(x, y)).into_storage();
                            let _ = write!(pixels, "{value:04x}");
                        }
                    }
                    pixels
                });
            }
        }
        #[cfg(feature = "raw-sdl")]
        {
            let Some(win) = self.win.as_mut() else { return };
            if duty >= cfbk_display::BL_TOP {
                win.update(&self.panel.0.borrow());
                return;
            }
            let src = self.panel.0.borrow();
            let mut dim: SimulatorDisplay<Rgb565> =
                SimulatorDisplay::new(Size::new(cfbk_ui::PANEL_W as u32, cfbk_ui::PANEL_H as u32));
            let scale = |v: u8, bits: u8| -> u8 {
                let max = (1u32 << bits) - 1;
                ((v as u32 * duty as u32) / cfbk_display::BL_TOP as u32).min(max) as u8
            };
            for y in 0..cfbk_ui::PANEL_H as i32 {
                for x in 0..cfbk_ui::PANEL_W as i32 {
                    let p = EgPoint::new(x, y);
                    let c = src.get_pixel(p);
                    let d = Rgb565::new(scale(c.r(), 5), scale(c.g(), 6), scale(c.b(), 5));
                    let _ = dim.draw_iter([Pixel(p, d)]);
                }
            }
            drop(src);
            win.update(&dim);
        }
    }
}

/// Push whatever the flow has painted to whatever is showing it: the SDL window
/// on a `--display` run, a counter under test. A board needs no such call — its
/// `cfbk_display` writes the ST7789 as it draws.
pub type Repaint = Rc<dyn Fn()>;

/// The mouse, presented as the panel's touch controller — and the window's pump.
///
/// Every wait in the flow polls `read()` on a ~16 ms cadence, so this is the one
/// place guaranteed to be reached often enough to both repaint the window and
/// drain SDL's event queue. Doing it here rather than on a timer is what keeps the
/// emulator single-threaded, exactly like the firmware's thread executor.
pub struct Touch {
    view: Rc<RefCell<Presenter>>,
    /// Where the button is currently held, or `None` when lifted.
    held: Option<EgPoint>,
    /// The window's close button was used; the caller ends the process.
    #[cfg(feature = "raw-sdl")]
    quit: Rc<Cell<bool>>,
    /// The wake button, held. A board has a real one (BAT_PWR); here it is the
    /// space bar, so the "power button sleeps from any screen" behaviour is
    /// reachable at all.
    #[cfg(feature = "raw-sdl")]
    wake: Rc<Cell<bool>>,
    /// `--taps`: a scripted finger *instead of* the mouse, so a flow behind the
    /// keypad can be driven without a person. The window still repaints and still
    /// takes its quit and wake keys, so the script is watchable.
    taps: Option<TapPad>,
}

impl cfbk_display::TouchPad for Touch {
    fn read(&mut self) -> Option<cfbk_ui::Point> {
        let mut view = self.view.borrow_mut();
        view.present();
        if let Some(remote) = &mut view.remote {
            return remote.sample();
        }
        #[cfg(feature = "raw-sdl")]
        for ev in view.win.as_mut()?.events() {
            match ev {
                SimulatorEvent::MouseButtonDown {
                    mouse_btn: MouseButton::Left,
                    point,
                } => self.held = Some(point),
                // Track the drag: the flow's hold-to-approve keeps checking that
                // the contact is still inside the button, so a slip off it must
                // read as a slip, not as a finger that never moved.
                SimulatorEvent::MouseMove { point } if self.held.is_some() => {
                    self.held = Some(point)
                }
                SimulatorEvent::MouseButtonUp {
                    mouse_btn: MouseButton::Left,
                    ..
                } => self.held = None,
                SimulatorEvent::KeyDown {
                    keycode: Keycode::Space,
                    ..
                } => self.wake.set(true),
                SimulatorEvent::KeyUp {
                    keycode: Keycode::Space,
                    ..
                } => self.wake.set(false),
                SimulatorEvent::Quit => self.quit.set(true),
                _ => {}
            }
        }
        if let Some(taps) = &mut self.taps {
            return taps.read();
        }
        self.held.map(|p| cfbk_ui::Point {
            x: p.x as u16,
            y: p.y as u16,
        })
    }
}

/// Every [`cfbk_display::Hooks`] method this build leaves at the trait's default,
/// and why that is the right answer here rather than an oversight.
///
/// The trait's defaults are exact no-ops, so a method nobody implements diverges
/// from `firmware/src/display.rs` in silence — which is what E150–E153 each were.
/// `every_display_hook_is_accounted_for` refuses a hook in neither column; it is
/// this list's only reader, so the list is gated to a test build.
#[cfg(test)]
const DEFAULTED_HOOKS: &[(&str, &str)] = &[
    (
        "secure_boot_enabled",
        "read from OTP; there are no fuses here, and `false` is what a device without \
         secure boot reports",
    ),
    (
        "sweep_dead_stack",
        "zeroes the board's own stack below a returned panel flow (firmware/src/sweep.rs); \
         a flow here runs on a host thread, whose stack is not device memory",
    ),
];

/// The board verbs, for a board that is a window.
///
/// Most are honest no-ops: there is no backlight to dim, no wake button, no OTP
/// to read a secure-boot bit out of. The ones that are not — the LED status a
/// ceremony borrows, the presence flags it shares with the transport — are real
/// state here, because the flow reads back what it writes.
pub struct EmuDisplayHooks {
    /// Shared with [`Touch`], which is what actually applies it.
    duty: Rc<Cell<u16>>,
    wake: Box<dyn Fn() -> bool>,
    led: Cell<u8>,
    timeout_ms: Cell<u32>,
    /// The local-PIN event, the attach clock and the reboot queue, all shared with the
    /// worker half — a board reaches the same three through `crate::handler`,
    /// `crate::usb_attach` and `crate::vendor`.
    links: PanelLinks,
    /// Host requests the device thread has not picked up. A modal holds the single
    /// executor, so this is the only way the flow can learn one is waiting.
    queued: Queued,
    /// Push the panel to the window. The RSA search is the only span that can
    /// reach it — `show_success`, the factory-reset notice and the boot splash
    /// paint into spans that poll no hook this build can push from (E301).
    repaint: Repaint,
    requests: Option<Arc<crate::surface::Requests>>,
    /// The presence flags the ceremonies share with the transports — the same
    /// object `hid.rs`'s keepalive reads and its `CTAPHID_CANCEL` writes. A board
    /// routes the three hooks below into `presence::ARBITER` for the same reason:
    /// a panel that keeps them to itself is a second copy nobody can see.
    signals: Arc<Signals>,
}

impl EmuDisplayHooks {
    pub fn new(
        duty: Rc<Cell<u16>>,
        wake: impl Fn() -> bool + 'static,
        queued: Queued,
        signals: Arc<Signals>,
        repaint: Repaint,
    ) -> Self {
        Self {
            duty,
            wake: Box::new(wake),
            led: Cell::default(),
            timeout_ms: Cell::new(30_000),
            links: PanelLinks::default(),
            queued,
            repaint,
            requests: None,
            signals,
        }
    }

    pub fn panel_pump(&self) -> impl std::future::Future<Output = ()> + 'static {
        let requests = self.requests.clone();
        let repaint = self.repaint.clone();
        async move {
            if let Some(requests) = requests {
                requests.pump(|| repaint()).await;
            }
            std::future::pending().await
        }
    }

    /// Both halves must share the same cells.
    pub fn links(&self) -> PanelLinks {
        self.links.clone()
    }
}

/// Hands the applet-tier randomness seam ([`cfbk_sdk::Rng`]) to `cfbk-rsa`, which
/// declares its own identical one two tiers down — the same bridge `firmware`'s
/// `core1::SdkRng` is.
struct EmuRsaRng<'a>(&'a mut dyn cfbk_sdk::Rng);

impl cfbk_rsa::Rng for EmuRsaRng<'_> {
    fn fill(&mut self, buf: &mut [u8]) {
        self.0.fill(buf);
    }
}

impl cfbk_display::Hooks for EmuDisplayHooks {
    fn set_backlight(&mut self, duty: u16) {
        self.duty.set(duty);
    }
    fn wake_pressed(&self) -> bool {
        (self.wake)()
    }
    fn led_status(&self) -> u8 {
        self.led.get()
    }
    fn set_led_status(&mut self, status: u8) {
        self.led.set(status);
    }
    /// The worker's clock, not one of the panel's own: `Job::Replug` restarts it,
    /// and an audit entry stamped here has to sort against a host-stamped one.
    fn attach_elapsed_ms(&self) -> u64 {
        self.links.attach.get().elapsed().as_millis() as u64
    }
    fn host_request_pending(&self) -> bool {
        self.queued.any() || self.queued.unplug_pending()
    }
    /// The floor is the whole point and every modal exit poll uses this form: a
    /// bare [`cfbk_display::Hooks::host_request_pending`] lets a host close a screen on
    /// its first poll, so a loop of any ungated command denies the on-device
    /// browse layer entirely (audit run-35).
    ///
    /// An *operator's* power cycle skips it: the floor is against a host repeating
    /// a command, and behind this one is a person pulling the key out, which on a
    /// board takes the screen with it at once. A USB/IP import is a host's, so it
    /// is floored with the rest.
    ///
    /// Everything else delegates rather than naming the sources a second time, as
    /// `firmware/src/worker.rs`'s pair does — the copy is what went stale there.
    fn host_request_pending_after(&self, since: embassy_time::Instant) -> bool {
        self.queued.unplug_pending()
            || (self.host_request_pending()
                && since.elapsed()
                    >= embassy_time::Duration::from_millis(cfbk_display::UI_YIELD_FLOOR_MS))
    }
    /// Queued for the device thread, which takes it after a waiting job or on an idle pass.
    fn request_reboot(&mut self, bootsel: bool) {
        self.links.reboot.set(Some(bootsel));
    }
    fn reboot_pending(&self) -> bool {
        self.links.reboot.get().is_some()
    }
    fn note_local_piv_changed(&mut self) {
        self.links.local_piv.set(true);
    }
    fn note_local_pin_changed(&mut self) {
        self.links.local_pin.set(true);
    }
    /// Both events mean the same thing to the worker — end the RAM `pinUvAuthToken`
    /// before either transport's next FIDO command — so they share one flag, as
    /// `firmware/src/display.rs` maps them to one signal.
    fn note_local_pin_failed(&mut self) {
        self.links.local_pin.set(true);
    }
    fn set_up_pending(&mut self, pending: bool) {
        self.signals.set_up_pending(pending);
    }
    /// `cfbk_display` only ever clears it; `true` is the transport's own verb, and
    /// [`Signals::cancel_active`] is the scoping `hid.rs` already applies to a
    /// `CTAPHID_CANCEL` — cancel what is in flight, and nothing when nothing is.
    fn set_cancel_requested(&mut self, requested: bool) {
        if requested {
            self.signals.cancel_active();
        } else {
            self.signals.clear_cancel();
        }
    }
    fn cancel_requested(&self) -> bool {
        self.signals.cancelled()
    }
    fn presence_timeout_ms(&self) -> u32 {
        self.timeout_ms.get()
    }
    fn set_presence_timeout_ms(&mut self, ms: u32) {
        self.timeout_ms.set(ms);
    }
    /// There is no accelerator here, but this trait's `None` means "no accelerator
    /// **and** no key" — where `cfbk_device::Hooks::rsa_search`'s `None` means "fall
    /// through to the applet's own single-core path", which is why a generate over
    /// the wire works on this build. Run that same path, one candidate per tick.
    ///
    /// This span never polls the pad, so it is the one place that has to push the
    /// window itself: the "generating" screen its caller painted, and then the arc
    /// each tick turns. Measured with a window open, without this the window sat
    /// on the screen from before the generate for 2.1–3.0 s at RSA-4096.
    fn rsa_search_progress(
        &mut self,
        nbits: usize,
        rng: &mut dyn cfbk_sdk::Rng,
        on_tick: &mut dyn FnMut(),
    ) -> Option<Box<cfbk_rsa::RsaKey>> {
        // `cfbk-rsa` declares its own `Rng`: it is an algorithm crate two tiers
        // below the applet seam and may not reach up for `cfbk_sdk::Rng`.
        let rng = &mut EmuRsaRng(rng);
        let mut keygen = cfbk_rsa::RsaKeygen::new(nbits);
        let mut sieve = cfbk_rsa::IncrementalSieve::new();
        (self.repaint)();
        let mut shown = std::time::Instant::now();
        let found = loop {
            on_tick();
            if shown.elapsed() >= std::time::Duration::from_millis(SPIN_PRESENT_MS) {
                (self.repaint)();
                shown = std::time::Instant::now();
            }
            match keygen.step(&mut sieve, rng) {
                cfbk_rsa::RsaStep::Done(key) => break Some(key),
                cfbk_rsa::RsaStep::Failed => break None,
                cfbk_rsa::RsaStep::More => {}
            }
        };
        // The window still holds the last accepted candidate — a prime of the key
        // just minted. `firmware/src/core1.rs` scrubs its own for the same reason.
        sieve.scrub();
        found
    }
}

/// The three pieces `cfbk_display::Ui::new` takes from a board, as one handle: a
/// panel to draw on, a pad to read, and the verbs neither of them covers. Kept
/// together because they are substituted together — a window and a mouse here, a
/// sink and a script under test.
pub struct PanelParts<P, T> {
    pub panel: P,
    pub touch: T,
    pub hooks: EmuDisplayHooks,
}

/// Open the window and hand back those pieces, plus the quit flag the caller
/// polls. `taps` replaces the mouse when a script was given.
pub fn open(
    taps: Option<TapPad>,
    queued: Queued,
    signals: Arc<Signals>,
    socket: Option<std::path::PathBuf>,
) -> (PanelParts<Panel, Touch>, Rc<Cell<bool>>) {
    let panel = Panel::new();
    let quit = Rc::new(Cell::new(false));
    let duty = Rc::new(Cell::new(cfbk_display::BL_TOP));
    let wake = Rc::new(Cell::new(false));
    let requests = Arc::<crate::surface::Requests>::default();
    let remote = socket.map(|p| {
        crate::surface::Remote::new(&p, wake.clone(), requests.clone())
            .unwrap_or_else(|e| crate::die(&e))
    });
    let headless = remote.is_some();
    let (touch, repaint) = Presenter::split(
        panel.clone(),
        duty.clone(),
        quit.clone(),
        wake.clone(),
        taps,
        remote,
    );
    let poll = headless.then(|| repaint.clone());
    let wake_pressed = move || {
        // The release loop polls only the power button. Pump the socket
        // without sampling a touch or advancing a script.
        if wake.get()
            && let Some(poll) = &poll
        {
            poll();
        }
        wake.get()
    };
    let mut hooks = EmuDisplayHooks::new(duty, wake_pressed, queued, signals, repaint);
    hooks.requests = headless.then_some(requests);
    (
        PanelParts {
            panel,
            touch,
            hooks,
        },
        quit,
    )
}

#[cfg(test)]
#[path = "display_tests.rs"]
mod tests;
