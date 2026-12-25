// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! This board's trusted display: the Waveshare RP2350-Touch-LCD-2.8 (ST7789 over
//! PIO serial output, CST328 touch over I2C1), plus the board verbs the flow asks for.
//!
//! The flow itself — which screen is shown when, the PIN pad, the Approve/Deny
//! wait — is [`cfbk_display`], where a host can run it against a window. What is
//! here is the part that is genuinely this board's: bringing the panel and the
//! touch controller up, and the [`cfbk_display::Hooks`] impl wiring the backlight
//! PWM, the wake button and the firmware's own globals back in.

use core::cell::RefCell;

use display_panel::{ColorInversion, ColorOrder};
use embassy_rp::gpio::{Input, Output};
use embassy_rp::i2c::{Blocking as I2cBlocking, I2c};
use embassy_rp::peripherals::I2C1;
use embassy_rp::pwm::{Config as PwmConfig, Pwm};
use embassy_time::{Duration, Instant, block_for};

extern crate alloc;
use alloc::boxed::Box;

use cfbk_display::{BL_TOP, TouchPad};
use cfbk_rsa::RsaKey;

use crate::flash_storage::FlashStorage;
use crate::handler::FidoRng;

#[path = "display_panel.rs"]
mod display_panel;
use display_panel::Panel;
pub(crate) use display_panel::PioDisplayTx;

pub use cfbk_display::{DeviceInfo, DeviceKeys, UI_YIELD_FLOOR_MS, piv_ref_title};

/// CST328 7-bit I2C address — the touch controller on the V1 revision of the
/// Waveshare board.
#[cfg(not(display_tp = "cst3530"))]
const CST328_ADDR: u16 = 0x1A;

/// CST3530 7-bit I2C address — the touch controller Waveshare swapped in on the
/// V2 revision. Select it with `DISPLAY_TP_CHIP=cst3530`.
#[cfg(display_tp = "cst3530")]
const CST3530_ADDR: u16 = 0x58;
/// Report block: nine bytes, the first point at `[4..8]`.
#[cfg(display_tp = "cst3530")]
const CST3530_DATA_REG: u32 = 0xD007_0000;
/// Writing this bare register address acks the report, letting the controller
/// latch the next one.
#[cfg(display_tp = "cst3530")]
const CST3530_END_READ_REG: u32 = 0xD000_02AB;

/// This board's instance of the flow.
pub type Ui = cfbk_display::Ui<'static, Panel, Touch, DisplayHooks>;
/// The on-screen presence backend over this board's panel.
pub type TouchPresence = cfbk_display::TouchPresence<'static, Panel, Touch, DisplayHooks>;
/// The cells this board's own screens borrow, handed to `build` and `status_task` only.
pub type Parked = cfbk_display::Parked<'static, FlashStorage, FidoRng>;

/// The panel's SPI bus + control pins, bundled so `main` stays
/// within embassy's argument cap when it hands the peripherals over.
pub struct PanelHw {
    pub spi: PioDisplayTx,
    pub cs: Output<'static>,
    pub dc: Output<'static>,
    pub rst: Output<'static>,
    /// GPIO16 backlight, driven as PWM for brightness (constructed at zero duty so
    /// the panel stays dark through init — no white flash).
    pub bl: Pwm<'static>,
}

/// The CST328 touch controller's I2C bus + reset pin.
pub struct TouchHw {
    pub i2c: I2c<'static, I2C1, I2cBlocking>,
    pub rst: Output<'static>,
}

/// PWM config for the GPIO16 backlight: 8-bit `top`, non-inverted (high = lit), with
/// `duty` as the on-fraction. Shared by `main`'s initial (zero-duty) construction and
/// every live brightness change so the polarity always matches.
pub fn backlight_cfg(duty: u16) -> PwmConfig {
    // `PwmConfig` is `#[non_exhaustive]`, so build from Default and set fields.
    let mut cfg = PwmConfig::default();
    cfg.top = BL_TOP;
    cfg.compare_a = duty.min(BL_TOP);
    cfg
}

/// The CST328 touch controller on I2C1. Owns only the bus; the reset pin is pulsed
/// once during [`build`].
pub struct Touch {
    i2c: I2c<'static, I2C1, I2cBlocking>,
}

impl Touch {
    /// Leave normal reporting mode set after the reset pulse — write register
    /// 0xD109 (REG_MODE_NORMAL) as a 2-byte big-endian address with no payload.
    /// CST328 only: it comes out of reset in monitor mode. The CST3530 reports in
    /// normal mode straight out of reset, and 0xD109 is not one of its register
    /// addresses (its map is four-byte addresses starting at 0xD00000xx).
    #[cfg(not(display_tp = "cst3530"))]
    fn normal_mode(&mut self) {
        let _ = self.i2c.blocking_write(CST328_ADDR, &[0xD1, 0x09]);
    }

    /// CST328 read: 7-byte report at register `0xD000`, cleared by writing `0xD005`.
    #[cfg(not(display_tp = "cst3530"))]
    fn read_report(&mut self) -> Option<cfbk_ui::Point> {
        let mut buf = [0u8; 7];
        let pt = match self
            .i2c
            .blocking_write_read(CST328_ADDR, &[0xD0, 0x00], &mut buf)
        {
            Ok(()) => cfbk_ui::touch::parse_cst328(&buf),
            Err(_) => None,
        };
        // Clear register 0xD005 (write address + a 0 byte) to ack the report.
        let _ = self.i2c.blocking_write(CST328_ADDR, &[0xD0, 0x05, 0x00]);
        pt
    }

    /// CST3530 read: nine-byte report at `0xD0070000`, acked by writing the bare
    /// `0xD00002AB` address. Any I2C error still acks, so a half-read frame can not
    /// wedge the controller's next report.
    #[cfg(display_tp = "cst3530")]
    fn read_report(&mut self) -> Option<cfbk_ui::Point> {
        let mut buf = [0u8; 9];
        let pt = match self.i2c.blocking_write_read(
            CST3530_ADDR,
            &CST3530_DATA_REG.to_be_bytes(),
            &mut buf,
        ) {
            Ok(()) => cfbk_ui::touch::parse_cst3530(&buf),
            Err(_) => None,
        };
        let _ = self
            .i2c
            .blocking_write(CST3530_ADDR, &CST3530_END_READ_REG.to_be_bytes());
        pt
    }
}

impl TouchPad for Touch {
    /// Read the first finger's coordinate, if any, then clear the report so the
    /// controller serves the next one. Any I2C error reads as "no touch". The
    /// coordinate is already in panel pixels (both controllers are read in the
    /// panel's own axes; the CST3530 path needs no swap either, confirmed against
    /// Waveshare's V2 BSP, which only remaps for non-zero rotations and the panel
    /// here is rotation 0).
    fn read(&mut self) -> Option<cfbk_ui::Point> {
        self.read_report()
    }
}

/// The board verbs and firmware globals the flow reaches through.
pub struct DisplayHooks {
    /// Backlight on GPIO16, driven as PWM for brightness control and held for the
    /// device's lifetime (dropping it disconnects the pad → black panel).
    bl: Pwm<'static>,
    // The CST328 reset (GPIO17), held so its pad isn't disconnected on drop (an
    // embassy `Output` sets funcsel = Null when dropped); never toggled after build.
    #[allow(dead_code)]
    tp_rst: Output<'static>,
    /// The display-sleep wake button (the board's BAT_PWR / a `WAKE_PIN` GPIO) paired
    /// with its `active_high` polarity, or `None` when `WAKE_PIN=none` (touch-only
    /// wake). Polled while asleep.
    wake_btn: Option<(Input<'static>, bool)>,
}

impl cfbk_display::Hooks for DisplayHooks {
    fn set_backlight(&mut self, duty: u16) {
        self.bl.set_config(&backlight_cfg(duty));
    }

    fn sweep_dead_stack(&mut self) {
        crate::sweep::dead_stack();
    }

    fn wake_pressed(&self) -> bool {
        match &self.wake_btn {
            Some((btn, active_high)) => {
                if *active_high {
                    btn.is_high()
                } else {
                    btn.is_low()
                }
            }
            None => false,
        }
    }

    fn led_status(&self) -> u8 {
        crate::led::status()
    }

    fn set_led_status(&mut self, status: u8) {
        crate::led::set_status(status);
    }

    fn attach_elapsed_ms(&self) -> u64 {
        crate::usb_attach::elapsed_ms()
    }

    fn host_request_pending_after(&self, since: Instant) -> bool {
        crate::worker::host_request_pending_after(since)
    }

    fn host_request_pending(&self) -> bool {
        crate::worker::host_request_pending()
    }

    fn request_reboot(&mut self, bootsel: bool) {
        crate::vendor::request_reboot(bootsel);
    }

    fn reboot_pending(&self) -> bool {
        crate::vendor::reboot_pending()
    }

    fn note_local_piv_changed(&mut self) {
        crate::handler::note_local_piv_changed();
    }

    fn note_local_pin_changed(&mut self) {
        crate::handler::note_local_pin_changed();
    }

    /// The same worker signal, because its whole effect is what both events need:
    /// end the RAM `pinUvAuthToken` before either transport's next FIDO command. They
    /// stay mapped together only while that holds — a re-key-*specific* side effect
    /// added there would then fire on a failed check too.
    fn note_local_pin_failed(&mut self) {
        crate::handler::note_local_pin_changed();
    }

    fn secure_boot_enabled(&self) -> bool {
        use cfbk_rescue::Platform as _;
        // A pure OTP read (no flash / no shared borrow) — true only on a fused,
        // secure-boot device, where the boot ROM actually verifies the image
        // signature on next boot.
        crate::rescue_platform::RescuePlatform
            .secure_boot_status()
            .enabled
    }

    fn set_up_pending(&mut self, pending: bool) {
        crate::presence::set_up_pending(pending);
    }

    fn set_cancel_requested(&mut self, requested: bool) {
        crate::presence::set_cancel_requested(requested);
    }

    fn cancel_requested(&self) -> bool {
        crate::presence::cancel_requested()
    }

    fn presence_timeout_ms(&self) -> u32 {
        crate::presence::presence_timeout_ms()
    }

    fn set_presence_timeout_ms(&mut self, ms: u32) {
        crate::presence::set_presence_timeout_ms(ms);
    }

    fn rsa_search_progress(
        &mut self,
        nbits: usize,
        rng: &mut dyn cfbk_sdk::Rng,
        on_tick: &mut dyn FnMut(),
    ) -> Option<Box<RsaKey>> {
        crate::core1::run_rsa_search_progress(nbits, rng, on_tick)
    }
}

/// Build and initialize the panel + touch from the raw peripherals, then hand them
/// to the flow. Blocking (~370 ms of panel/touch reset) — `main` calls this *after*
/// the USB task is spawned, so the interrupt executor keeps enumerating while these
/// busy-waits run on the thread executor; enumeration is never delayed.
pub fn build(
    panel: PanelHw,
    touch: TouchHw,
    info: DeviceInfo,
    cells: Parked,
    rng: &'static RefCell<FidoRng>,
    wake_btn: Option<(Input<'static>, bool)>,
) -> Ui {
    let PanelHw {
        spi,
        cs,
        dc,
        rst,
        bl,
    } = panel;
    let TouchHw {
        i2c,
        rst: mut tp_rst,
    } = touch;

    // ST7789 240x320 portrait. Inversion and color order from board config.
    let invert = if crate::BUILD_DISPLAY_INVERT_COLORS {
        ColorInversion::Inverted
    } else {
        ColorInversion::Normal
    };
    let color_order = match crate::BUILD_DISPLAY_COLOR_ORDER {
        1 => ColorOrder::Bgr,
        _ => ColorOrder::Rgb,
    };
    let mut damage_key_bytes = [0u8; 16];
    cfbk_sdk::Rng::fill(&mut *rng.borrow_mut(), &mut damage_key_bytes);
    let damage_key = [
        u64::from_le_bytes(damage_key_bytes[..8].try_into().unwrap()),
        u64::from_le_bytes(damage_key_bytes[8..].try_into().unwrap()),
    ];
    let panel = Panel::new(spi, cs, dc, rst, damage_key, invert, color_order);

    // CST328 reset pulse (high → low → high), then normal reporting mode. The
    // CST3530 wants the same pulse (10 ms low, 50 ms high by its BSP) and needs no
    // mode write, so the only difference here is the second half.
    tp_rst.set_high();
    block_for(Duration::from_millis(10));
    tp_rst.set_low();
    block_for(Duration::from_millis(10));
    tp_rst.set_high();
    block_for(Duration::from_millis(50));
    let touch = Touch { i2c };
    #[cfg(not(display_tp = "cst3530"))]
    let touch = {
        let mut touch = touch;
        touch.normal_mode();
        touch
    };

    let hooks = DisplayHooks {
        bl,
        tp_rst,
        wake_btn,
    };
    Ui::new(panel, touch, hooks, info, cells)
}

/// The ambient status screen. `#[embassy_executor::task]` cannot be generic, so
/// this monomorphic wrapper is what the spawner takes; the loop itself is
/// [`cfbk_display::status_loop`].
#[embassy_executor::task]
pub async fn status_task(ui: &'static RefCell<Ui>, cells: Parked) {
    cfbk_display::status_loop(ui, cells).await;
}
