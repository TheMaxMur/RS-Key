// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Composite USB device: FIDO CTAPHID + CCID smart-card + emulated keyboard.
//! USB framing runs in Non-secure; the Secure [`worker::Worker`] owns applets,
//! keys and storage. Higher-priority transport interrupts keep USB alive during
//! crypto. [`core1`] joins Secure RSA prime searches.
#![no_std]
#![no_main]
#![expect(unsafe_code, reason = "board glue; docs/unsafe.md lists every site")]

use core::cell::RefCell;

use embassy_executor::Spawner;
use embassy_rp::bind_interrupts;
use embassy_rp::dma::InterruptHandler as DmaIrq;
use embassy_rp::flash::{Blocking, Flash};
use embassy_rp::peripherals::{DMA_CH0, PIO0, TRNG, USB};
use embassy_rp::pio::InterruptHandler as PioIrq;
// The `ws2812` LED backend drives the addressable LED over the PIO. Any non-`none`
// build compiles all three hardware backends so the driver is runtime-selectable
// from the phy record (PicoForge); a `none` build pulls in none of them. DMA_CH0
// and the PIO0/DMA IRQs stay bound unconditionally (the type is used by
// `bind_interrupts!` below — harmless when no backend uses it).
#[cfg(any(feature = "display", feature = "display-keys", not(led_kind = "none")))]
use embassy_rp::pio::Pio;
#[cfg(not(led_kind = "none"))]
use embassy_rp::pio_programs::ws2812::{PioWs2812, PioWs2812Program};
use embassy_rp::trng::{Config as TrngConfig, InterruptHandler as TrngIrq, Trng};
use embassy_rp::usb::InterruptHandler as UsbIrq;
use static_cell::StaticCell;

use rsk_crypto::{Device, FusedKey};
use rsk_fs::Fs;

mod core1;
// The panel transport (PIO display + retained-damage Panel) is shared by the
// touchscreen `display` build and the button-driven `display-keys` build; what
// sits above it (the touch flow vs the key flow) differs per feature.
#[cfg(feature = "display")]
mod display;
#[cfg(feature = "display-keys")]
mod display_keys;
#[cfg(any(feature = "display", feature = "display-keys"))]
mod display_panel;
mod flash_storage;
mod handler;
#[cfg(feature = "display-keys")]
#[cfg_attr(feature = "no-touch", allow(dead_code))]
mod keys_menu;

mod led;
mod otp_kbd;
mod otp_keys;
mod pin_lock;
mod presence;
mod rescue_platform;
mod sweep;

mod trustzone;
mod usb_attach;
mod usb_fence;
mod vendor;
mod worker;

// The `display` build turns the ST7789 panel into the status indicator, and its
// backlight sits on GPIO16 — the default addressable-LED pin. So the panel and the
// LED can't coexist: the flavor must be built `LED_KIND=none` (which also frees
// GPIO16). Fail loudly at compile time rather than silently double-claim the pin.
#[cfg(all(feature = "display", not(led_kind = "none")))]
compile_error!(
    "the `display` build requires LED_KIND=none (the ST7789 panel replaces the LED \
     and its backlight uses GPIO16); build with `LED_KIND=none ... --features \
     display` — the `firmware-display` nix flavor sets this for you"
);
// The two screen builds are mutually exclusive: `display` drives the panel from
// a touch pad, `display-keys` from a physical button — never both.
#[cfg(all(feature = "display", feature = "display-keys"))]
compile_error!(
    "`display` and `display-keys` are mutually exclusive; pick the build that \
     matches the board's input"
);
#[cfg(all(feature = "display-keys", not(led_kind = "none")))]
compile_error!(
    "the `display-keys` build requires LED_KIND=none (the panel replaces the LED); \
     build with `LED_KIND=none ... --features display-keys`"
);

use flash_storage::FLASH_SIZE;
use handler::{FidoRng, Store};
#[cfg(not(any(feature = "display", feature = "display-keys")))]
use presence::ButtonPresence;
use worker::Worker;

use core::alloc::{GlobalAlloc, Layout};
use embedded_alloc::LlffHeap as Heap;

/// The heap `rsk-rsa`'s big integers and the ML-DSA keys live on, zeroing each
/// block as it is freed: `num-bigint-dig` frees its limbs unwiped. `realloc` stays
/// the default alloc-copy-free, so a grown `Vec`'s old block is wiped too.
struct ZeroingHeap(Heap);

// SAFETY: both methods forward to `Heap` under the caller's own contract, and
// `dealloc` writes only into the block the caller is handing back.
unsafe impl GlobalAlloc for ZeroingHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's `alloc` contract, passed through unchanged.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // Words over the aligned body, bytes at the ends: an RSA keygen frees tens
        // of megabytes, and a byte loop is four times the stores.
        let len = layout.size();
        let head = ptr.align_offset(size_of::<u32>()).min(len);
        let words = (len - head) / size_of::<u32>();
        // SAFETY: `ptr` is a live block of `len` bytes this allocator handed out
        // (the caller's contract), so every store lands inside it, and `body` is
        // 4-aligned by `head`. Volatile, so no dead-store elimination drops them.
        unsafe {
            for i in 0..head {
                ptr.add(i).write_volatile(0);
            }
            let body = ptr.add(head).cast::<u32>();
            for i in 0..words {
                body.add(i).write_volatile(0);
            }
            for i in head + words * size_of::<u32>()..len {
                ptr.add(i).write_volatile(0);
            }
            self.0.dealloc(ptr, layout);
        }
    }
}

#[global_allocator]
static HEAP: ZeroingHeap = ZeroingHeap(Heap::empty());

const HEAP_SIZE: usize = 128 * 1024;

#[unsafe(link_section = ".start_block")]
#[used]
static IMAGE_DEF: embassy_rp::block::ImageDef = embassy_rp::block::ImageDef::secure_exe();

bind_interrupts!(struct Irqs {
    PIO0_IRQ_0 => PioIrq<PIO0>;
    DMA_IRQ_0 => DmaIrq<DMA_CH0>;
    USBCTRL_IRQ => trustzone::usb::InterruptHandler, UsbIrq<USB>;
    TRNG_IRQ => TrngIrq<TRNG>;
});

const fn env_u16(s: &str) -> u16 {
    let b = s.as_bytes();
    let mut acc = 0u16;
    let mut i = 0;
    while i < b.len() {
        acc = acc * 10 + (b[i] - b'0') as u16;
        i += 1;
    }
    acc
}
const USB_VID: u16 = env_u16(env!("PK_USB_VID"));
const USB_PID: u16 = env_u16(env!("PK_USB_PID"));
const USB_MANUFACTURER: &str = env!("PK_USB_MANUFACTURER");
const USB_PRODUCT: &str = env!("PK_USB_PRODUCT");

/// The Yubico USB identity presented when the effective VID is Yubico's and the
/// phy record carries no explicit string override — so a runtime VID-only repoint
/// to Yubico still "just works" for ykman / Yubico Authenticator, which key off
/// this reader name (manufacturer + product). An explicit phy `usb_manufacturer`
/// (`0x0F`) or `usb_product` (`0x09`) tag always wins over these defaults.
const YUBICO_VID: u16 = 0x1050;
const YUBICO_MANUFACTURER: &str = "Yubico";
const YUBICO_PRODUCT: &str = "YubiKey RSK OTP+FIDO+CCID";

// A string descriptor longer than `USB_STR_MAX` code units panics embassy-usb at
// enumeration, and nothing recovers it in software — so catch a bad build-time
// override here rather than on the bench. Byte length is the conservative proxy:
// non-ASCII costs at least as many bytes as code units.
const _: () = assert!(USB_MANUFACTURER.len() <= rsk_phy::USB_STR_MAX);
const _: () = assert!(USB_PRODUCT.len() <= rsk_phy::USB_STR_MAX);
const _: () = assert!(YUBICO_MANUFACTURER.len() <= rsk_phy::USB_STR_MAX);
const _: () = assert!(YUBICO_PRODUCT.len() <= rsk_phy::USB_STR_MAX);

/// OpenPGP AID manufacturer id for an effective USB VID: the Yubico id when the
/// key presents the Yubico VID (so hosts show the same vendor as a real YubiKey),
/// else the unmanaged range. Keyed on the EFFECTIVE (phy-overridden) VID, not the
/// build VID, so a runtime Yubico repoint is internally consistent.
/// ⚠ this lets a phy-repointed default key present a full Yubico identity at
/// runtime — a deliberate masquerade capability (see docs/threat-model.md).
fn openpgp_mfr_for(vid: u16) -> u16 {
    if vid == YUBICO_VID {
        rsk_openpgp::consts::OPGP_MFR_YUBICO
    } else {
        rsk_openpgp::consts::OPGP_MFR_UNMANAGED
    }
}

const fn env_u32(s: &str) -> u32 {
    let b = s.as_bytes();
    let mut acc = 0u32;
    let mut i = 0;
    while i < b.len() {
        acc = acc * 10 + (b[i] - b'0') as u32;
        i += 1;
    }
    acc
}
const XOSC_DELAY_MULT: u32 = env_u32(env!("PK_XOSC_DELAY_MULT"));

// Build-time LED defaults. The runtime `EF_PHY` record (PicoForge / `rsk hw`)
// overrides each at boot; absent that, the LED behaves exactly as the build
// flags say. Only a non-`none` build renders an LED, so these exist only there.
// The wire-order default lives in `led` (the `LED_RG_SWAP` atomic seeds from the
// `led_order` cfg). `BUILD_DRIVER` maps the build LED_KIND onto the phy driver
// numbering (1=gpio, 2=pimoroni, 3=ws2812, 4=rgb_gpio).
#[cfg(not(led_kind = "none"))]
const BUILD_LED_PIN: u8 = env_u16(env!("PK_LED_PIN")) as u8;
// Optional LED power-enable pin: a GPIO driven high at boot to power a gated LED
// rail (the Seeed XIAO RP2350's WS2812 sits behind GP23). Off unless `LED_POWER_PIN`
// is set; the LED block claims and holds it. Only a rendered LED needs a rail.
#[cfg(not(led_kind = "none"))]
const BUILD_LED_POWER_ENABLED: bool = env_u16(env!("PK_LED_POWER_ENABLED")) != 0;
#[cfg(not(led_kind = "none"))]
const BUILD_LED_POWER_PIN: u8 = env_u16(env!("PK_LED_POWER_PIN")) as u8;
#[cfg(not(feature = "display-keys"))]
const BUILD_PRESENCE_IS_GPIO: bool = env_u16(env!("PK_PRESENCE_IS_GPIO")) != 0;
#[cfg(not(any(feature = "display", feature = "display-keys")))]
const BUILD_PRESENCE_PIN: u8 = env_u16(env!("PK_PRESENCE_PIN")) as u8;
#[cfg(not(any(feature = "display", feature = "display-keys")))]
const BUILD_PRESENCE_ACTIVE_HIGH: bool = env_u16(env!("PK_PRESENCE_ACTIVE_HIGH")) != 0;

// Active-high polarity only applies to a GPIO presence button (BOOTSEL has a fixed
// sense); flag a stray `PRESENCE_ACTIVE_HIGH` set without a GPIO `PRESENCE_PIN`.
#[cfg(not(any(feature = "display", feature = "display-keys")))]
const _: () = assert!(
    !BUILD_PRESENCE_ACTIVE_HIGH || BUILD_PRESENCE_IS_GPIO,
    "PRESENCE_ACTIVE_HIGH only applies with a GPIO PRESENCE_PIN"
);

// A `display` build takes user presence from the touchscreen, not a GPIO button, so a
// `PRESENCE_PIN` would be silently ignored — fail the build loudly instead (mirrors
// the LED_KIND guard above). The non-display path consumes both consts directly.
#[cfg(feature = "display")]
const _: () = assert!(
    !BUILD_PRESENCE_IS_GPIO,
    "PRESENCE_PIN has no effect on a `display` build (presence is the touchscreen); \
     drop PRESENCE_PIN, or build without --features display"
);

// Display-sleep wake button (the `display` build only): build.rs bakes the GPIO
// (default 25 = the BAT_PWR / KEY_BAT button on the Waveshare RP2350-Touch-LCD-2.8),
// whether it is enabled (`WAKE_PIN=none` disables it for touch-only wake) and its
// polarity. `main` claims the pin and hands an `Input` to `display::Ui::build`.
#[cfg(feature = "display")]
const BUILD_WAKE_ENABLED: bool = env_u16(env!("PK_WAKE_ENABLED")) != 0;
#[cfg(feature = "display")]
const BUILD_WAKE_PIN: u8 = env_u16(env!("PK_WAKE_PIN")) as u8;
#[cfg(feature = "display")]
const BUILD_WAKE_ACTIVE_HIGH: bool = env_u16(env!("PK_WAKE_ACTIVE_HIGH")) != 0;

// The wake button must not collide with the LCD/touch GPIOs (10..=18) the display build
// already drives — catch a bad `WAKE_PIN` at compile time rather than double-claim a pad.
#[cfg(feature = "display")]
const _: () = assert!(
    !BUILD_WAKE_ENABLED || BUILD_WAKE_PIN < 10 || BUILD_WAKE_PIN > 18,
    "WAKE_PIN collides with an LCD/touch GPIO (10..=18) owned by the display build"
);
// Display GPIOs — defaults for the Waveshare RP2350-Touch-LCD-2.8.
// Override via BOARD=<name> or individual PK_DISPLAY_* env vars. Shared by the
// `display` (touch) and `display-keys` (button) panel builds; the touch-only
// knobs (PWM slice/channel, I2C, wake button) stay `display`-gated.
#[cfg(any(feature = "display", feature = "display-keys"))]
const BUILD_DISPLAY_SPI_FREQ_HZ: u32 = env_u32(env!("PK_DISPLAY_SPI_FREQ_HZ"));
/// The display build's system clock. The panel's PIO program spends two instructions
/// per serial bit, so `clk_sys` has to be exactly twice `display.spi_freq_hz` for the
/// divider to be 1 — which is what puts this above the RP2350's rated 150 MHz. The
/// trade is written down in docs/limitations.md; the const assert below is what stops
/// a board file from moving one half of it without the other.
#[cfg(any(feature = "display", feature = "display-keys"))]
const BUILD_DISPLAY_SYS_CLOCK_HZ: u32 = 160_000_000;

#[cfg(any(feature = "display", feature = "display-keys"))]
const _: () = assert!(
    BUILD_DISPLAY_SYS_CLOCK_HZ == BUILD_DISPLAY_SPI_FREQ_HZ * 2,
    "display.spi_freq_hz must be exactly half the system clock: the PIO emits one bit \
     per two cycles, and any other ratio needs a divider the transport does not set"
);
#[cfg(any(feature = "display", feature = "display-keys"))]
const BUILD_DISPLAY_CS: u8 = env_u16(env!("PK_DISPLAY_CS")) as u8;
#[cfg(any(feature = "display", feature = "display-keys"))]
const BUILD_DISPLAY_DC: u8 = env_u16(env!("PK_DISPLAY_DC")) as u8;
#[cfg(any(feature = "display", feature = "display-keys"))]
const BUILD_DISPLAY_RST: u8 = env_u16(env!("PK_DISPLAY_RST")) as u8;
#[cfg(any(feature = "display", feature = "display-keys"))]
const BUILD_DISPLAY_BL_PIN: u8 = env_u16(env!("PK_DISPLAY_BL_PIN")) as u8;
#[cfg(feature = "display")]
const BUILD_DISPLAY_BL_PWM_SLICE: u8 = env_u16(env!("PK_DISPLAY_BL_PWM_SLICE")) as u8;
#[cfg(feature = "display")]
const BUILD_DISPLAY_BL_PWM_CHANNEL: u8 = env_u16(env!("PK_DISPLAY_BL_PWM_CHANNEL")) as u8;
#[cfg(any(feature = "display", feature = "display-keys"))]
const BUILD_DISPLAY_TP_RST: u8 = env_u16(env!("PK_DISPLAY_TP_RST")) as u8;
#[cfg(feature = "display")]
const BUILD_DISPLAY_I2C_FREQ_HZ: u32 = env_u32(env!("PK_DISPLAY_I2C_FREQ_HZ"));
#[cfg(any(feature = "display", feature = "display-keys"))]
pub(crate) const BUILD_DISPLAY_INVERT_COLORS: bool = env_u16(env!("PK_DISPLAY_INVERT_COLORS")) != 0;
#[cfg(any(feature = "display", feature = "display-keys"))]
pub(crate) const BUILD_DISPLAY_COLOR_ORDER: u8 = env_u16(env!("PK_DISPLAY_COLOR_ORDER")) as u8;
/// ST7789 MADCTL scan-direction bits (MY|MX|MV) — the GEEK's landscape 1.14"
/// module uses 0x70; the touch build keeps its own portrait sequence.
#[cfg(feature = "display-keys")]
pub(crate) const BUILD_DISPLAY_MADCTL_SCAN: u8 = env_u16(env!("PK_DISPLAY_MADCTL_SCAN")) as u8;
/// GRAM window offset for partial-glass modules (see `display_panel`).
#[cfg(feature = "display-keys")]
pub(crate) const BUILD_DISPLAY_WIN_OFF: (u16, u16) = (
    env_u16(env!("PK_DISPLAY_WIN_X")),
    env_u16(env!("PK_DISPLAY_WIN_Y")),
);

// Display control GPIOs are board-configurable and claimed via AnyPin::steal
// (CS/DC/RST/TP_RST) or a plain output (BL); PIO owns 10/11 and, on the touch
// build, I2C1 owns 6/7. Reject a pad owned by two drivers at compile time (no
// runtime guard).
#[cfg(any(feature = "display", feature = "display-keys"))]
const _: () = {
    const DISPLAY_CTLS: &[u8] = &[
        BUILD_DISPLAY_CS,
        BUILD_DISPLAY_DC,
        BUILD_DISPLAY_RST,
        BUILD_DISPLAY_TP_RST,
        BUILD_DISPLAY_BL_PIN,
    ];
    // Pins the panel's hard-wired PIO serial link (10/11) own; the touch build
    // additionally has I2C1 (6/7).
    #[cfg(feature = "display")]
    const HW_PINS: &[u8] = &[10, 11, 6, 7];
    #[cfg(feature = "display-keys")]
    const HW_PINS: &[u8] = &[10, 11];

    const fn contains(hay: &[u8], needle: u8) -> bool {
        let mut i = 0;
        while i < hay.len() {
            if hay[i] == needle {
                return true;
            }
            i += 1;
        }
        false
    }

    let mut i = 0;
    while i < DISPLAY_CTLS.len() {
        let mut j = i + 1;
        while j < DISPLAY_CTLS.len() {
            assert!(DISPLAY_CTLS[i] != DISPLAY_CTLS[j], "duplicate panel GPIO");
            j += 1;
        }
        i += 1;
    }

    let mut i = 0;
    while i < DISPLAY_CTLS.len() {
        assert!(
            !contains(HW_PINS, DISPLAY_CTLS[i]),
            "panel control GPIO overlaps hard-wired PIO/I2C1 pin 6/7/10/11"
        );
        i += 1;
    }

    #[cfg(feature = "display")]
    if BUILD_WAKE_ENABLED {
        assert!(
            !contains(HW_PINS, BUILD_WAKE_PIN),
            "WAKE_PIN overlaps hard-wired PIO/I2C1 pin 6/7/10/11"
        );
        let mut i = 0;
        while i < DISPLAY_CTLS.len() {
            assert!(
                DISPLAY_CTLS[i] != BUILD_WAKE_PIN,
                "panel control GPIO overlaps WAKE_PIN"
            );
            i += 1;
        }
    }

    #[cfg(not(led_kind = "none"))]
    {
        let mut i = 0;
        while i < DISPLAY_CTLS.len() {
            assert!(
                DISPLAY_CTLS[i] != BUILD_LED_PIN,
                "panel control GPIO overlaps LED_PIN"
            );
            i += 1;
        }
        if BUILD_LED_POWER_ENABLED {
            let mut i = 0;
            while i < DISPLAY_CTLS.len() {
                assert!(
                    DISPLAY_CTLS[i] != BUILD_LED_POWER_PIN,
                    "panel control GPIO overlaps LED_POWER_PIN"
                );
                i += 1;
            }
        }
    }
};

// Backlight PWM: the only valid (pin, slice, channel) combos on the RP2350.
// Build.rs bakes the values; catch an unsupported combo at compile time so the
// runtime `_ => unreachable!(...)` arm below is reachable only on a typo'd build.
#[cfg(feature = "display")]
const _: () = assert!(
    matches!(
        (
            BUILD_DISPLAY_BL_PIN,
            BUILD_DISPLAY_BL_PWM_SLICE,
            BUILD_DISPLAY_BL_PWM_CHANNEL
        ),
        (16, 0, 0) | (17, 0, 1) | (18, 1, 0) | (19, 1, 1) | (20, 2, 0) | (21, 2, 1)
    ),
    "unsupported backlight PWM config (BL_PIN, SLICE, CHANNEL) — \
     see the Pwm::new_output_* match in main.rs for the supported set"
);

// Optional nuisance user/status LED to hold OFF at boot (`USR_LED_PIN`): a plain
// GPIO some boards wire to an onboard LED that lights by default (the Seeed XIAO
// RP2350's active-low USR LED on GP25). Independent of the addressable status LED,
// so it applies on a `none` build too; driven to its OFF level and held for the
// device's lifetime. Off unless `USR_LED_PIN` is set.
const BUILD_USR_LED_ENABLED: bool = env_u16(env!("PK_USR_LED_ENABLED")) != 0;
const BUILD_USR_LED_PIN: u8 = env_u16(env!("PK_USR_LED_PIN")) as u8;
const BUILD_USR_LED_ACTIVE_HIGH: bool = env_u16(env!("PK_USR_LED_ACTIVE_HIGH")) != 0;

// USR_LED_PIN must own its pad — reject a build that aims it at any pin another
// driver already claims, each check gated to where that pin exists.
#[cfg(not(any(feature = "display", feature = "display-keys")))]
const _: () = assert!(
    !(BUILD_USR_LED_ENABLED && BUILD_PRESENCE_IS_GPIO && BUILD_USR_LED_PIN == BUILD_PRESENCE_PIN),
    "USR_LED_PIN must not equal a GPIO PRESENCE_PIN"
);
#[cfg(not(led_kind = "none"))]
const _: () = assert!(
    !(BUILD_USR_LED_ENABLED && BUILD_USR_LED_PIN == BUILD_LED_PIN),
    "USR_LED_PIN must not equal LED_PIN"
);
#[cfg(not(led_kind = "none"))]
const _: () = assert!(
    !(BUILD_USR_LED_ENABLED && BUILD_LED_POWER_ENABLED && BUILD_USR_LED_PIN == BUILD_LED_POWER_PIN),
    "USR_LED_PIN must not equal LED_POWER_PIN"
);
// A display build has no onboard nuisance LED to silence — the panel replaces the
// LED and already drives the LCD/touch GPIOs (10..=18) plus the GP25 wake button —
// so USR_LED_PIN there is only a chance to double-claim a panel pad; refuse it.
#[cfg(feature = "display")]
const _: () = assert!(
    !BUILD_USR_LED_ENABLED,
    "USR_LED_PIN is not supported on a display build (the panel replaces the onboard LED)"
);

#[cfg(led_kind = "ws2812")]
const BUILD_DRIVER: u8 = 3;
#[cfg(led_kind = "gpio")]
const BUILD_DRIVER: u8 = 1;
#[cfg(led_kind = "pimoroni")]
const BUILD_DRIVER: u8 = 2;
#[cfg(led_kind = "rgb_gpio")]
const BUILD_DRIVER: u8 = 4;
#[cfg(led_kind = "rgb_gpio")]
const _: () = {
    // Romu owns GPIO27–29 for RGB. These configurable owners bypass typed pins.
    assert!(
        !(BUILD_PRESENCE_IS_GPIO && matches!(BUILD_PRESENCE_PIN, 27..=29)),
        "PRESENCE_PIN overlaps a Romu RGB pin"
    );
    assert!(
        !(BUILD_LED_POWER_ENABLED && matches!(BUILD_LED_POWER_PIN, 27..=29)),
        "LED_POWER_PIN overlaps a Romu RGB pin"
    );
    assert!(
        !(BUILD_USR_LED_ENABLED && matches!(BUILD_USR_LED_PIN, 27..=29)),
        "USR_LED_PIN overlaps a Romu RGB pin"
    );
};

// Holds the LED power-enable `Output` for the device's lifetime; dropping it would
// release the pad and let the gated LED rail fall (see the LED block below).
#[cfg(not(led_kind = "none"))]
static LED_PWR: StaticCell<embassy_rp::gpio::Output<'static>> = StaticCell::new();
// Holds the USR-LED-off `Output` for the device's lifetime; dropping it would
// release the pad and let a pulled nuisance LED light again (see the boot block).
static USR_LED: StaticCell<embassy_rp::gpio::Output<'static>> = StaticCell::new();
// SAFETY INVARIANT: `FS`, `FLASH_CELL`, `RNG_CELL`, `PRESENCE`, and `RESCUE_PLATFORM`
// live behind `RefCell` and are ONLY ever accessed from the thread executor (the
// worker and its synchronous applet dispatch). The interrupt executor (USB tasks)
// never touches them — cross-executor data uses `embassy_sync::Mutex` (see
// `EXCHANGE` in worker.rs). Within the thread executor, `borrow_mut()` never spans
// an `.await`: flash ops resolve immediately via `block_on`, and all dispatch is
// synchronous. Clippy's `await_holding_refcell_ref` lint catches regressions.
static FS: static_cell::ConstStaticCell<RefCell<Store>> =
    static_cell::ConstStaticCell::new(RefCell::new(Fs::new(flash_storage::FlashStorage)));
static FLASH_CELL: StaticCell<RefCell<flash_storage::AsyncFlash>> = StaticCell::new();
static RNG_CELL: StaticCell<RefCell<FidoRng>> = StaticCell::new();
static PRESENCE: StaticCell<RefCell<presence::Presence>> = StaticCell::new();
static RESCUE_PLATFORM: StaticCell<RefCell<rescue_platform::RescuePlatform>> = StaticCell::new();
/// What `rsk-device` reaches back into this board for (the LED atomics, the soft
/// lock's watchdog register, the dual-core prime search). Same RefCell invariant
/// as the cells above: thread-executor only.
static DEVICE_HOOKS: StaticCell<RefCell<handler::DeviceHooks>> = StaticCell::new();
/// The device's one FIDO session state. Static because both the CTAPHID handler and
/// the CCID transport's FIDO applet borrow it for the whole run — a second copy
/// would hand a host a second per-boot PIN-mismatch budget.
static FIDO_STATE: StaticCell<RefCell<rsk_fido::FidoState>> = StaticCell::new();
// Same RefCell invariant as FS/RNG above — thread-executor only.
// Sized for a 32-byte phy product plus the appended YubiKey interface-token
// suffix (`normalize_usb_product`), so a masquerade name is never truncated.
static PHY_PRODUCT: StaticCell<[u8; 64]> = StaticCell::new();
// Holds a phy-provided iManufacturer string (`0x0F`) for the device's lifetime so
// the descriptor's `&'static str` outlives the embassy Builder. 32-byte phy cap.
static PHY_MANUFACTURER: StaticCell<[u8; 64]> = StaticCell::new();
/// The trusted-display panel + touch, shared by `status_task` (ambient status) and
/// the `TouchPresence` backend (the confirm prompt). Both run on the THREAD executor;
/// `TouchPresence::request` is synchronous, so they never race. Same RefCell
/// invariant as FS/RNG above — borrows never span `.await`.
#[cfg(feature = "display")]
static UI: StaticCell<RefCell<display::Ui>> = StaticCell::new();
/// The touchless (`display-keys`) panel, shared by `status_task`, the confirm
/// wait and the no-host menu — all synchronous on the thread executor.
#[cfg(feature = "display-keys")]
static KEY_UI: StaticCell<display_keys::SharedPanel> = StaticCell::new();
/// The device identity the display's own screens unbox the resident-credential seed
/// with, behind the `'static` reference their [`display::Parked`] cells carry.
#[cfg(feature = "display")]
static DISPLAY_KEYS: StaticCell<display::DeviceKeys> = StaticCell::new();

/// Hold core0's stack to the floor the linker gave it.
///
/// `flip-link` already puts this stack at the bottom of RAM, so running off it
/// lands in unmapped space and faults — that is what guards it today, and it
/// needs no help. What it does not do is say so in the code: drop the linker and
/// the floor goes with it, silently, leaving the stack growing into `.bss`
/// again. `MSPLIM` states the bound where it can be read, and traps the SP
/// decrement rather than the write that follows it. Core1 arms its own — the
/// register is per-core, and there the guard is load-bearing ([`core1`]).
fn arm_stack_limit() {
    // Provided by cortex-m-rt (and rewritten by flip-link when it inverts RAM).
    unsafe extern "C" {
        static _stack_end: u8;
    }
    // SAFETY: writes this core's stack-limit register, first thing in `main`,
    // with the linker's own end-of-stack address — no live frame sits below it.
    unsafe { cortex_m::register::msplim::write(&raw const _stack_end as u32) };
}

struct WorkerInit {
    fs: &'static RefCell<Store>,
    rng: &'static RefCell<handler::FidoRng>,
    presence: &'static RefCell<presence::Presence>,
    platform: &'static RefCell<rescue_platform::RescuePlatform>,
    hooks: &'static RefCell<handler::DeviceHooks>,
    fido_state: &'static RefCell<rsk_fido::FidoState>,
    serial_id: [u8; 8],
    serial_hash: [u8; 32],
    mkek_source: Option<FusedKey>,
    devk_source: Option<FusedKey>,
    kv_total: u32,
    openpgp_mfr: u16,
}

#[inline(never)]
fn initialize_worker(init: WorkerInit) -> Worker<'static> {
    let WorkerInit {
        fs,
        rng,
        presence,
        platform,
        hooks,
        fido_state,
        serial_id,
        serial_hash,
        mkek_source,
        devk_source,
        kv_total,
        openpgp_mfr,
    } = init;
    // Return this constructor frame before the worker polls command futures.
    static CTAP_STATE: StaticCell<handler::Ctap<'static>> = StaticCell::new();
    static CCID_STATE: StaticCell<handler::Ccid<'static>> = StaticCell::new();
    let ctap = CTAP_STATE.init_with(|| {
        handler::Ctap::new(
            fs,
            rng,
            hooks,
            presence,
            fido_state,
            vendor::VendorPlatform,
            serial_id,
            serial_hash,
            mkek_source,
            devk_source,
        )
    });
    let ccid = CCID_STATE.init_with(|| {
        handler::Ccid::new(
            fs,
            rng,
            hooks,
            presence,
            fido_state,
            platform,
            vendor::VendorPlatform,
            serial_id,
            serial_hash,
            mkek_source,
            devk_source,
            kv_total,
            flash_storage::FLASH_SIZE as u32,
            openpgp_mfr,
        )
    });
    Worker::new(ctap, ccid, rng, presence)
}

// The first poll runs after main returns its peripheral-initialization frame.
// Run below USB/transport priorities so their keepalives can preempt crypto.
#[embassy_executor::task]
async fn worker_task(
    init: WorkerInit,
    spawner: Spawner,
    usb: embassy_rp::Peri<'static, embassy_rp::peripherals::USB>,
    seal_restart: bool,
) {
    let mut worker = initialize_worker(init);
    if seal_restart {
        worker.reboot(1).await;
    }
    trustzone::usb::init(usb);
    spawner.spawn(trustzone::launch().unwrap());
    worker.run().await;
}

unsafe extern "C" {
    static __kvmain_start: u32;
    static __kvmain_end: u32;
    static __kvcnt_start: u32;
    static __kvcnt_end: u32;
}

fn kvmain_range() -> core::ops::Range<u32> {
    let start = core::ptr::addr_of!(__kvmain_start) as u32;
    let end = core::ptr::addr_of!(__kvmain_end) as u32;
    start..end
}

fn kvcnt_range() -> core::ops::Range<u32> {
    let start = core::ptr::addr_of!(__kvcnt_start) as u32;
    let end = core::ptr::addr_of!(__kvcnt_end) as u32;
    start..end
}

#[inline(never)]
fn initialize_storage(
    flash: &'static RefCell<flash_storage::AsyncFlash>,
    serial_hash: [u8; 32],
    latched: bool,
) -> &'static RefCell<Store> {
    flash_storage::initialize_storage(
        flash,
        kvmain_range(),
        kvcnt_range(),
        rsk_store::authenticated::KeySource::new(
            serial_hash,
            flash_storage::read_storage_root,
            latched,
        ),
    );
    FS.take()
}

static STORAGE_READY: embassy_sync::signal::Signal<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    (),
> = embassy_sync::signal::Signal::new();

#[embassy_executor::task]
async fn storage_task(
    flash: &'static RefCell<flash_storage::AsyncFlash>,
    serial_hash: [u8; 32],
    latched: bool,
    epoch: [u8; 16],
    result: &'static core::cell::Cell<Option<&'static RefCell<Store>>>,
) {
    // A separate poll keeps constructor frames off main's peripheral-init frame.
    let fs = initialize_storage(flash, serial_hash, latched);
    let _recovery_required = fs.borrow_mut().boot_storage(epoch).is_err();
    result.set(Some(fs));
    STORAGE_READY.signal(());
}

#[embassy_executor::task]
async fn main(spawner: Spawner) {
    arm_stack_limit();

    let mut config = embassy_rp::config::Config::default();
    #[cfg(any(feature = "display", feature = "display-keys"))]
    {
        config.clocks = embassy_rp::clocks::ClockConfig::system_freq(BUILD_DISPLAY_SYS_CLOCK_HZ)
            .expect("the display system clock must have valid PLL parameters");
    }
    if let Some(xosc) = config.clocks.xosc.as_mut() {
        xosc.delay_multiplier = XOSC_DELAY_MULT;
    }
    let p = embassy_rp::init(config);

    {
        use core::mem::MaybeUninit;
        static mut HEAP_MEM: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
        // SAFETY: runs once, before any allocation, over memory declared in this
        // block and so nameable by nothing else.
        unsafe {
            HEAP.0
                .init(core::ptr::addr_of_mut!(HEAP_MEM) as usize, HEAP_SIZE)
        }
    }

    let serial_id = embassy_rp::otp::get_chipid().unwrap_or(0).to_le_bytes();
    let serial_hash = rsk_crypto::sha256(&serial_id);
    // Use the validated latch snapshot: a second failed read must not reopen arms.
    let provisioning = otp_keys::check_boot_provisioning();
    let latched = provisioning.map_or(true, |raw| {
        raw.is_some_and(rsk_rescue::otp_lock::arms_closed)
    });
    let seal_pending =
        matches!(provisioning, Ok(Some(raw)) if !rsk_rescue::otp_lock::arms_closed(raw));
    // The applets carry these readers, not the keys: a fused key exists in RAM only
    // for the operation that asked for it, so a bug that discloses adjacent memory
    // has nothing to disclose — the OTP window is not RAM.
    let mut mkek_source: Option<FusedKey> = Some(if latched {
        FusedKey::latched(otp_keys::read_mkek)
    } else {
        FusedKey::open(otp_keys::read_mkek)
    });
    let devk_source: Option<FusedKey> = Some(FusedKey::open(otp_keys::read_devk));
    otp_keys::sw_lock_key_page();
    let seal_restart;

    let mut trng_cfg = TrngConfig::default();
    // The default sample_count (25) is too low for some RP2350 ROSC units: the
    // TRNG's autocorrelation health-check fails, the hardware soft-resets and
    // re-samples in a loop, so seeding the DRBG (48 B, `FidoRng::new`) blocked
    // ~90 s on EVERY boot on one Waveshare RP2350 unit (variable 30–105 s). A
    // higher sample_count decorrelates consecutive ROSC samples so the check
    // passes the first time (~1.5 s boot, HW-verified). Entropy quality is
    // unchanged — the NIST health checks stay enabled, the source is unchanged.
    trng_cfg.sample_count = 1000;
    let trng = Trng::new(p.TRNG, Irqs, trng_cfg);
    let mut rng = FidoRng::new(trng);
    let mut storage_epoch = [0; 16];
    rsk_sdk::Rng::fill(&mut rng, &mut storage_epoch);

    // The display-keys build defers the hardening lap past the MKEK window (see
    // below), so it records only the lap's gate here.
    #[cfg(feature = "display-keys")]
    let mut lap_needed = false;

    let flash = Flash::<_, Blocking, FLASH_SIZE>::new_blocking(p.FLASH);
    let flash_cell = FLASH_CELL.init(RefCell::new(flash_storage::wrap_flash(flash)));
    static MOUNTED: StaticCell<core::cell::Cell<Option<&'static RefCell<Store>>>> =
        StaticCell::new();
    let mounted = MOUNTED.init(core::cell::Cell::new(None));
    spawner.spawn(storage_task(flash_cell, serial_hash, latched, storage_epoch, mounted).unwrap());
    STORAGE_READY.wait().await;
    let fs_ref = mounted
        .take()
        .expect("storage task publishes its handle before signaling");
    let (usb_vid, usb_pid, phy_product, phy_manufacturer, usb_itf, _phy, rng) = {
        let mut fs = fs_ref.borrow_mut();
        fs.scan(); // recover dynamic files (counter, resident creds) from flash

        let mut usb_vid = USB_VID;
        let mut usb_pid = USB_PID;
        // Explicit phy string overrides; `None` ⇒ the VID-derived default, then the
        // build const, are chosen at the identity assembly below. The product is
        // normalized against the ykman YK4_ crash; the manufacturer is copied verbatim
        // (that crash is a product/reader-name concern only). Both need a StaticCell so
        // the descriptor's `&'static str` outlives the USB Builder. The phy record also
        // drives the LED hardware, applied at the spawn site below.
        let mut phy_product: Option<&str> = None;
        let mut phy_manufacturer: Option<&str> = None;
        // Not `rsk_phy::load`: it folds "never written" into "the flash would not say",
        // and the second one then takes the build defaults -- including the interface
        // mask, which is the one field here that is a gate rather than an identity.
        let phy_boot = rsk_phy::boot_load(&mut fs);
        let storage_ready = fs.storage_state() == rsk_fs::storage::StorageState::Ready;
        let usb_itf = if storage_ready {
            phy_boot.usb_itf()
        } else {
            rsk_phy::USB_ITF_CCID
        };
        let phy = phy_boot.record().copied();
        if let Some(phy) = phy {
            if let Some((vid, pid)) = phy.vid_pid {
                (usb_vid, usb_pid) = (vid, pid);
            }
            if let Some(s) = phy.usb_product.as_ref().and_then(|prod| prod.as_str()) {
                let buf = PHY_PRODUCT.init([0; 64]);
                let n = rsk_phy::normalize_usb_product(s.as_bytes(), buf);
                phy_product = core::str::from_utf8(&buf[..n]).ok();
            }
            if let Some(s) = phy.usb_manufacturer.as_ref().and_then(|m| m.as_str()) {
                // Clamp to the descriptor ceiling, not the buffer: the binding limit is
                // the 64-byte USB control buffer (USB_STR_MAX code units), not this cell.
                let buf = PHY_MANUFACTURER.init([0; 64]);
                let n = rsk_phy::clamp_usb_string(s.as_bytes(), buf);
                phy_manufacturer = core::str::from_utf8(&buf[..n]).ok();
            }
            // Touch-wait timeout (phy tag 0x08, seconds; 0/absent = default).
            presence::set_timeout_secs(phy.presence_timeout.unwrap_or(0));
        }

        // Provision/recover all persistent state BEFORE attaching to USB. `builder.build()`
        // below asserts the bus pull-up (embassy `driver.start` -> `set_pullup_en`), so the
        // host starts enumerating the instant we attach. The task that answers control
        // transfers (`usb_task` -> `device.run()`) must then be spawned with no blocking
        // work in between — otherwise the host enumerates into a device that is attached
        // but mute and times out the first descriptor request. That window (heaviest on a
        // fresh device: seed + attestation cert + OpenPGP DEK + flash writes) was the
        // "blink red / not recognised until several replugs" report on a Waveshare RP2350.

        // Boot is the one place the firmware needs the MKEK's value rather than a way
        // to read it, and this block is that place: the read dies at its closing brace,
        // and everything past it carries only `mkek_source`.
        {
            use rsk_rescue::otp_lock::{
                KeyRows, PRE_OTP_DEVICE_KEY, PRE_OTP_FIDO, PRE_OTP_KEY_UNREADABLE, PRE_OTP_OATH,
                PRE_OTP_OTP, PRE_OTP_PIV, PRE_OTP_STORAGE,
            };
            let mut key = rsk_secret::Secret::<[u8; 32]>::zeroed();
            let rows = match otp_keys::read_boot_mkek(key.expose_mut()) {
                // The latch burns only over fused keys, so blank rows past it are a fault
                // too: taken for a blank page, the passes would provision under the serial.
                KeyRows::Blank if latched => KeyRows::Unreadable,
                rows => rows,
            };
            let mkek = (rows == KeyRows::Fused).then_some(&key);
            let dev = Device {
                serial_hash: &serial_hash,
                serial_id: &serial_id,
                otp_key: mkek.map(|k| k.expose()),
                latched,
            };
            // A fused key the boot cannot read is no blank page: each step in the else
            // would re-seal, provision or migrate under the chip-serial arm what only the
            // fused root should hold. None runs, and READ 1E/07 says why.
            if rows == KeyRows::Unreadable || !storage_ready {
                rescue_platform::record_pre_otp_left(Some(PRE_OTP_KEY_UNREADABLE));
            } else {
                // What each pass left under the pre-burn key is what the page-58 lock waits on.
                let passes = [
                    (
                        rsk_fido::seed::migrate_keydev_boot(&dev, &mut fs).unwrap_or(true),
                        PRE_OTP_FIDO,
                    ),
                    (
                        rsk_rescue::keydev::migrate_kbase(&dev, &mut fs, &mut rng),
                        PRE_OTP_DEVICE_KEY,
                    ),
                    (rsk_piv::migrate_kbase(&dev, &mut fs, &mut rng), PRE_OTP_PIV),
                    (
                        rsk_oath::migrate_seal(&dev, &mut fs, &mut rng),
                        PRE_OTP_OATH,
                    ),
                    (rsk_otp::migrate_seal(&dev, &mut fs, &mut rng), PRE_OTP_OTP),
                ];
                let left = passes.iter().filter(|(l, _)| *l).fold(
                    if fs.storage_root_closed() {
                        0
                    } else {
                        PRE_OTP_STORAGE
                    },
                    |m, (_, bit)| m | bit,
                );
                rescue_platform::record_pre_otp_left(dev.otp_key.is_some().then_some(left));
                rsk_fido::credential::migrate_rp_seal(&dev, &mut fs);
                let _ = rsk_fido::seed::ensure_seed(&dev, &mut fs, &mut rng);
                let _ = rsk_openpgp::scan_files(&dev, &mut fs, &mut rng);
            }
            let mut scrub_ready = true;
            if storage_ready {
                let _ = rsk_devconf::scrub_legacy_lock(&mut fs);
                let _ = rsk_fido::credmgmt::settle_rp_records(&mut fs);
                // One-shot at-rest hardening: the seal migrations above leave the superseded
                // chip-serial-sealed copies recoverable from a flash dump until a GC lap
                // reclaims the page. The marker, the write order and the crash-safety are
                // `rsk_fs::run_at_rest_lap`; here because the lap is a multi-second stall
                // that belongs before USB attach, at an attended provisioning boot, and
                // because the OTP gate is ours — a pre-OTP board has nothing weaker to
                // supersede. See `flash_storage::FlashStorage::compact`.
                //
                // Standing here AFTER the migrations is not what makes the order hold, and
                // each of them re-arms before its own superseding write for that reason: a
                // boot where one silently skipped a record — a faulted `read_key`, a refused
                // `put` — latches the marker anyway, and the boot that finally migrates that
                // record finds the lap gated shut for the life of the key. The re-arm costs
                // nothing at this position: it clears the marker the lap below re-latches.
                if mkek.is_some() {
                    if seal_pending && rescue_platform::RescuePlatform.pre_otp_left() == Some(0) {
                        scrub_ready = rsk_rescue::seal::scrub_before_seal(&mut fs);
                    } else {
                        // The display-keys build paints its boot page and runs the
                        // lap once the panel is up (`lap_needed`, later in `main`):
                        // the ~30 s stall shows a working page, not a black one.
                        #[cfg(feature = "display-keys")]
                        {
                            lap_needed = !fs.has_data(rsk_fido::consts::EF_HARDENED);
                        }
                        #[cfg(not(feature = "display-keys"))]
                        rsk_fs::run_at_rest_lap(&mut fs);
                    }
                }
            }
            use rsk_rescue::Platform;
            let mut marker = [0; 1];
            let scrubbed = scrub_ready
                && fs.read(rsk_fs::EF_HARDENED, &mut marker) == Some(1)
                && marker == [1];
            let outcome = rsk_rescue::seal::seal_at_boot(
                &mut otp_keys::Page58,
                rescue_platform::RescuePlatform.pre_otp_left(),
                scrubbed,
                latched,
            );
            rescue_platform::record_auto_seal(outcome.status);
            seal_restart = outcome.restart;
            if outcome.quarantine {
                otp_keys::quarantine_provisioning();
                mkek_source = Some(FusedKey::latched(otp_keys::read_mkek));
                let _ = fs.mount_storage();
            }
        }
        // PHY carries the boot-default LED brightness + steady (PicoForge's global LED
        // knobs) and the RS-Key wire-order tag. Apply them BEFORE `load_led_config` so
        // a per-status `EF_LED_CONF` (set via `rsk led`) overrides brightness/steady;
        // the wire order is not in EF_LED_CONF, so it stands.
        #[cfg(not(led_kind = "none"))]
        if let Some(phy) = &phy {
            // OPT_DIMM ("LED Dimmable") gates the global brightness override: without
            // it, the boot brightness is not forced and the per-status EF_LED_CONF /
            // defaults stand, so the toggle actually means something.
            if phy.opts & rsk_phy::OPT_DIMM != 0
                && let Some(b) = phy.led_brightness
            {
                led::set_all_brightness(b);
            }
            led::set_steady(phy.opts & rsk_phy::OPT_LED_STEADY != 0);
            if let Some(order) = phy.led_order {
                led::set_rg_swap(order != 0);
            }
            // Runtime LED count from phy; 0 or None means "use the build default"
            // (already set as `RUNTIME_LEDS = MAX_LEDS` at init).
            if let Some(n) = phy.led_num.filter(|&n| n > 0) {
                led::set_runtime_leds(n);
            }
        }
        vendor::load_led_config(&mut fs);

        (
            usb_vid,
            usb_pid,
            phy_product,
            phy_manufacturer,
            usb_itf,
            phy,
            rng,
        )
    };
    #[cfg(not(led_kind = "none"))]
    let phy = _phy;
    let rng_ref = RNG_CELL.init(RefCell::new(rng));

    let device_release: u16 = 0x0BFA;

    {
        let (manufacturer, product) = if usb_vid == YUBICO_VID {
            (YUBICO_MANUFACTURER, YUBICO_PRODUCT)
        } else {
            (USB_MANUFACTURER, USB_PRODUCT)
        };
        trustzone::usb::set_identity(
            rsk_usb::identity::Identity::new(
                usb_vid,
                usb_pid,
                device_release,
                usb_itf,
                usb_vid == YUBICO_VID,
                phy_manufacturer.unwrap_or(manufacturer),
                phy_product.unwrap_or(product),
                "rs-key-0001",
            )
            .unwrap()
            .with_pinpad_verify(cfg!(feature = "display"))
            .unwrap(),
        );
    }
    let openpgp_mfr = openpgp_mfr_for(usb_vid);
    #[cfg(not(led_kind = "none"))]
    let _hp = trustzone::led_spawner();
    // Hold a nuisance onboard user LED off (`USR_LED_PIN`), independent of the
    // addressable status LED so it also applies on a `none` build. Drive the pad to
    // the LED's OFF level and park the `Output` for the device's lifetime — dropping
    // it would release the pad back to its (pulled) reset state and relight the LED.
    if BUILD_USR_LED_ENABLED {
        use embassy_rp::gpio::{Level, Output};
        // Active-low LED (default) is off when HIGH; active-high is off when LOW.
        let off = if BUILD_USR_LED_ACTIVE_HIGH {
            Level::Low
        } else {
            Level::High
        };
        // Safety: this runs only when USR_LED is enabled, which the const asserts
        // above forbid on a display build; on every other build they prove the pin
        // collides with no LED data/power pin nor a GPIO presence pin.
        let any = unsafe { embassy_rp::gpio::AnyPin::steal(BUILD_USR_LED_PIN) };
        USR_LED.init(Output::new(any, off));
    }

    // The generic LED backends read the phy record at runtime. Romu fixes its
    // RGB backend because its three cathodes are wired to specific pins. A
    // `none` build is headless (the status engine still runs — vendor SET/GET LED
    // keep working — but nothing renders it). The runtime pin reaches the PIO state
    // machine via a `match` that moves the shared `sm0`/`DMA_CH0` across its
    // mutually-exclusive arms (every `PioWs2812` erases the pin type, so all arms
    // share one type) — embassy has no `PioPin for AnyPin`, but it doesn't need one.
    #[cfg(not(led_kind = "none"))]
    {
        use embassy_rp::gpio::{Level, Output};
        use embassy_rp::pwm::Pwm;

        // A build whose default LED pin collides with a GPIO presence pin is a
        // configuration error — reject it at compile time, never at runtime on the
        // boot path (a host-written phy record must not be able to reach a panic).
        const _: () = assert!(
            !(BUILD_PRESENCE_IS_GPIO && BUILD_PRESENCE_PIN == BUILD_LED_PIN),
            "PK_PRESENCE_PIN must not equal PK_LED_PIN on a GPIO-presence build"
        );
        // A power-enable pin (`LED_POWER_PIN`) must own its own pad — reject a build
        // that points it at the LED data pin or a GPIO presence pin, same as above.
        const _: () = assert!(
            !BUILD_LED_POWER_ENABLED || BUILD_LED_POWER_PIN != BUILD_LED_PIN,
            "PK_LED_POWER_PIN must not equal PK_LED_PIN"
        );
        const _: () = assert!(
            !BUILD_LED_POWER_ENABLED
                || !BUILD_PRESENCE_IS_GPIO
                || BUILD_LED_POWER_PIN != BUILD_PRESENCE_PIN,
            "PK_LED_POWER_PIN must not equal a GPIO PK_PRESENCE_PIN"
        );
        // Some boards gate the LED's power rail behind an enable GPIO (the Seeed XIAO
        // RP2350's WS2812 is powered by GP23, driven high). Raise the rail BEFORE the
        // driver below clocks data into an otherwise-unpowered LED. The `Output` is
        // parked in a StaticCell for the device's lifetime — a dropped one would
        // release the pad and drop the rail.
        if BUILD_LED_POWER_ENABLED {
            // Safety: the const asserts above guarantee this pin is handed to no other
            // driver (never the LED data pin nor the GPIO presence pin).
            let any = unsafe { embassy_rp::gpio::AnyPin::steal(BUILD_LED_POWER_PIN) };
            LED_PWR.init(Output::new(any, Level::High));
        }
        // PHY led_gpio overrides the build LED_PIN; out of range, or aimed at a pad
        // another driver already owns, falls back to the build default rather than
        // two owners of one pad (the const asserts above only bind BUILD_LED_PIN).
        let led_gpio = phy
            .as_ref()
            .and_then(|p| p.led_gpio)
            .filter(|&g| g <= 29)
            .filter(|&g| !(BUILD_PRESENCE_IS_GPIO && g == BUILD_PRESENCE_PIN))
            .filter(|&g| !(BUILD_LED_POWER_ENABLED && g == BUILD_LED_POWER_PIN))
            .filter(|&g| !(BUILD_USR_LED_ENABLED && g == BUILD_USR_LED_PIN))
            .unwrap_or(BUILD_LED_PIN);
        // PHY led_driver (1=gpio, 2=pimoroni, 3=ws2812) overrides the build kind;
        // anything else (unset, or the N/A esp32 value) keeps the build default.
        let led_driver = if cfg!(led_kind = "rgb_gpio") {
            // An older EF_PHY may select a driver wired to a different board.
            BUILD_DRIVER
        } else {
            match phy.as_ref().and_then(|p| p.led_driver) {
                Some(d @ 1..=3) => d,
                _ => BUILD_DRIVER,
            }
        };
        // Publish the boot-resolved phy values so CONFIG_READ can show the host
        // the effective LED pin/driver + touch timeout, not a bare "default". A
        // headless `led_kind="none"` build compiles this whole block out, leaving
        // CONFIG_READ's effective map empty.
        // The floor `set_timeout_secs` applies has to show up here too, or a record
        // storing 5 would advertise a 5 s window the device never actually waits.
        let effective_timeout_secs = phy
            .as_ref()
            .and_then(|p| p.presence_timeout)
            .filter(|&t| t != 0)
            .map(|t| t.max(presence::MIN_TIMEOUT_SECS))
            .unwrap_or(30);
        rsk_fido::config::set_effective_phy(led_gpio, led_driver, effective_timeout_secs);

        match led_driver {
            #[cfg(led_kind = "rgb_gpio")]
            BUILD_DRIVER => {
                let red = Output::new(p.PIN_29, Level::High);
                let green = Output::new(p.PIN_28, Level::High);
                let blue = Output::new(p.PIN_27, Level::High);
                _hp.spawn(led::rgb_gpio_task(red, green, blue).unwrap());
            }
            1 => {
                // `gpio`: a plain on/off LED on `led_gpio`. `Output<'static>` erases
                // the pin, so every arm is the same type.
                macro_rules! gpio_pin {
                    ($pin:expr) => {
                        Output::new($pin, Level::Low)
                    };
                }
                let led = match led_gpio {
                    0 => gpio_pin!(p.PIN_0),
                    1 => gpio_pin!(p.PIN_1),
                    2 => gpio_pin!(p.PIN_2),
                    3 => gpio_pin!(p.PIN_3),
                    4 => gpio_pin!(p.PIN_4),
                    5 => gpio_pin!(p.PIN_5),
                    6 => gpio_pin!(p.PIN_6),
                    7 => gpio_pin!(p.PIN_7),
                    8 => gpio_pin!(p.PIN_8),
                    9 => gpio_pin!(p.PIN_9),
                    10 => gpio_pin!(p.PIN_10),
                    11 => gpio_pin!(p.PIN_11),
                    12 => gpio_pin!(p.PIN_12),
                    13 => gpio_pin!(p.PIN_13),
                    14 => gpio_pin!(p.PIN_14),
                    15 => gpio_pin!(p.PIN_15),
                    16 => gpio_pin!(p.PIN_16),
                    17 => gpio_pin!(p.PIN_17),
                    18 => gpio_pin!(p.PIN_18),
                    19 => gpio_pin!(p.PIN_19),
                    20 => gpio_pin!(p.PIN_20),
                    21 => gpio_pin!(p.PIN_21),
                    22 => gpio_pin!(p.PIN_22),
                    23 => gpio_pin!(p.PIN_23),
                    24 => gpio_pin!(p.PIN_24),
                    25 => gpio_pin!(p.PIN_25),
                    26 => gpio_pin!(p.PIN_26),
                    27 => gpio_pin!(p.PIN_27),
                    28 => gpio_pin!(p.PIN_28),
                    _ => gpio_pin!(p.PIN_29),
                };
                _hp.spawn(led::gpio_task(led).unwrap());
            }
            2 => {
                // `pimoroni`: a 3-pin PWM RGB on fixed pins (Pimoroni Tiny 2350) —
                // R=GPIO18 (slice1·A), G=GPIO19 (slice1·B), B=GPIO20 (slice2·A);
                // common-anode polarity is in `led::pimoroni_cfg`. led_gpio is N/A.
                let rg = Pwm::new_output_ab(p.PWM_SLICE1, p.PIN_18, p.PIN_19, led::pimoroni_cfg());
                let b = Pwm::new_output_a(p.PWM_SLICE2, p.PIN_20, led::pimoroni_cfg());
                _hp.spawn(led::pimoroni_task(rg, b).unwrap());
            }
            _ => {
                // `ws2812` (driver 3, and the safe fallback): the single addressable
                // RGB LED on `led_gpio`. Wire order is a software r/g swap in the
                // task (`led::set_rg_swap`), so embassy's color order stays `Rgb`.
                let Pio {
                    mut common, sm0, ..
                } = Pio::new(p.PIO0, Irqs);
                let program = PioWs2812Program::new(&mut common);
                macro_rules! ws2812_pin {
                    ($pin:expr) => {
                        PioWs2812::with_color_order(
                            &mut common,
                            sm0,
                            p.DMA_CH0,
                            Irqs,
                            $pin,
                            &program,
                        )
                    };
                }
                let ws2812 = match led_gpio {
                    0 => ws2812_pin!(p.PIN_0),
                    1 => ws2812_pin!(p.PIN_1),
                    2 => ws2812_pin!(p.PIN_2),
                    3 => ws2812_pin!(p.PIN_3),
                    4 => ws2812_pin!(p.PIN_4),
                    5 => ws2812_pin!(p.PIN_5),
                    6 => ws2812_pin!(p.PIN_6),
                    7 => ws2812_pin!(p.PIN_7),
                    8 => ws2812_pin!(p.PIN_8),
                    9 => ws2812_pin!(p.PIN_9),
                    10 => ws2812_pin!(p.PIN_10),
                    11 => ws2812_pin!(p.PIN_11),
                    12 => ws2812_pin!(p.PIN_12),
                    13 => ws2812_pin!(p.PIN_13),
                    14 => ws2812_pin!(p.PIN_14),
                    15 => ws2812_pin!(p.PIN_15),
                    16 => ws2812_pin!(p.PIN_16),
                    17 => ws2812_pin!(p.PIN_17),
                    18 => ws2812_pin!(p.PIN_18),
                    19 => ws2812_pin!(p.PIN_19),
                    20 => ws2812_pin!(p.PIN_20),
                    21 => ws2812_pin!(p.PIN_21),
                    22 => ws2812_pin!(p.PIN_22),
                    23 => ws2812_pin!(p.PIN_23),
                    24 => ws2812_pin!(p.PIN_24),
                    25 => ws2812_pin!(p.PIN_25),
                    26 => ws2812_pin!(p.PIN_26),
                    27 => ws2812_pin!(p.PIN_27),
                    28 => ws2812_pin!(p.PIN_28),
                    _ => ws2812_pin!(p.PIN_29),
                };
                _hp.spawn(led::ws2812_task(ws2812).unwrap());
            }
        }
    }

    // Trusted display (the `display` build — always `LED_KIND=none` per the guard
    // above, so the LED block compiled out and PIO0/I2C1/GPIO16 are free). Build the
    // panel + touch here, after the USB task is spawned, so its ~370 ms reset runs
    // while the interrupt executor enumerates — never delaying it. `status_task`
    // mirrors the device status; the `TouchPresence` backend (the `presence::Presence`
    // below) paints the confirm prompt. Both share the panel via the `UI` cell on the
    // thread executor.
    #[cfg(feature = "display")]
    let display_ui = {
        use embassy_rp::gpio::{Level, Output};
        use embassy_rp::i2c::{Config as I2cConfig, I2c};
        use embassy_rp::pwm::Pwm;

        let Pio {
            mut common, sm0, ..
        } = Pio::new(p.PIO0, Irqs);
        let spi = display::PioDisplayTx::new(
            &mut common,
            sm0,
            p.PIN_10,
            p.PIN_11,
            p.DMA_CH0,
            Irqs,
            BUILD_DISPLAY_SPI_FREQ_HZ,
        );

        let mut i2c_cfg = I2cConfig::default();
        i2c_cfg.frequency = BUILD_DISPLAY_I2C_FREQ_HZ;
        let i2c = I2c::new_blocking(p.I2C1, p.PIN_7, p.PIN_6, i2c_cfg);

        let cs = Output::new(
            // SAFETY: a board-config panel pin that `main` hands to no other driver.
            unsafe { embassy_rp::gpio::AnyPin::steal(BUILD_DISPLAY_CS) },
            Level::High,
        );
        let dc = Output::new(
            // SAFETY: a board-config panel pin that `main` hands to no other driver.
            unsafe { embassy_rp::gpio::AnyPin::steal(BUILD_DISPLAY_DC) },
            Level::Low,
        );
        let rst = Output::new(
            // SAFETY: a board-config panel pin that `main` hands to no other driver.
            unsafe { embassy_rp::gpio::AnyPin::steal(BUILD_DISPLAY_RST) },
            Level::High,
        );
        // Display-sleep wake button (default the BAT_PWR / KEY_BAT button on GPIO25).
        // Active-low with an internal pull-up by default (`WAKE_ACTIVE_HIGH` flips it);
        // `WAKE_PIN=none` leaves it unwired so only a touch wakes. Stealing the pin is
        // sound: it is never handed to another driver — the const asserts above keep it
        // off the LCD range, the hard-wired PIO/I2C1 pins and the panel control lines.
        let wake_btn = if BUILD_WAKE_ENABLED {
            use embassy_rp::gpio::{Input, Pull};
            let pull = if BUILD_WAKE_ACTIVE_HIGH {
                Pull::Down
            } else {
                Pull::Up
            };
            Some((
                Input::new(
                    // SAFETY: sound for the reason given above — no other driver gets it.
                    unsafe { embassy_rp::gpio::AnyPin::steal(BUILD_WAKE_PIN) },
                    pull,
                ),
                BUILD_WAKE_ACTIVE_HIGH,
            ))
        } else {
            None
        };
        // Backlight PWM — pin, slice, and channel from the board config.
        let bl = {
            let cfg = display::backlight_cfg(0);
            match (
                BUILD_DISPLAY_BL_PIN,
                BUILD_DISPLAY_BL_PWM_SLICE,
                BUILD_DISPLAY_BL_PWM_CHANNEL,
            ) {
                (16, 0, 0) => Pwm::new_output_a(p.PWM_SLICE0, p.PIN_16, cfg),
                (17, 0, 1) => Pwm::new_output_b(p.PWM_SLICE0, p.PIN_17, cfg),
                (18, 1, 0) => Pwm::new_output_a(p.PWM_SLICE1, p.PIN_18, cfg),
                (19, 1, 1) => Pwm::new_output_b(p.PWM_SLICE1, p.PIN_19, cfg),
                (20, 2, 0) => Pwm::new_output_a(p.PWM_SLICE2, p.PIN_20, cfg),
                (21, 2, 1) => Pwm::new_output_b(p.PWM_SLICE2, p.PIN_21, cfg),
                _ => {
                    // Guarded by the const assert below — unreachable at runtime,
                    // kept so the match stays exhaustive over (pin, slice, channel).
                    unreachable!("unsupported backlight PWM config")
                }
            }
        };
        let tp_rst = Output::new(
            // SAFETY: a board-config panel pin that `main` hands to no other driver.
            unsafe { embassy_rp::gpio::AnyPin::steal(BUILD_DISPLAY_TP_RST) },
            Level::High,
        );

        let panel = display::PanelHw {
            spi,
            cs,
            dc,
            rst,
            bl,
        };
        let touch = display::TouchHw { i2c, rst: tp_rst };
        let info = display::DeviceInfo {
            version: device_release,
            chipid: u64::from_le_bytes(serial_id),
        };
        // The device key material the read-only Passkeys tab needs to unbox the
        // resident-credential seed on demand (the same identity the worker's `Ctx`
        // carries). Copied — these are all `Copy`, so the worker below still gets them.
        let keys: &'static display::DeviceKeys = DISPLAY_KEYS.init(display::DeviceKeys {
            serial_id,
            serial_hash,
            mkek_source,
        });
        // The worker's `fs_ref` and `rng_ref`, for the panel's own screens only: the
        // `TouchPresence` backend below gets the `Ui` alone.
        let cells = display::Parked::new(fs_ref, keys, rng_ref);
        // Reborrow the `&'static mut` from the cell as a shared `&'static` so both
        // `status_task` and the `TouchPresence` backend can hold it (a shared
        // reference is `Copy`; the `RefCell` provides the interior mutability).
        let ui: &'static RefCell<display::Ui> = UI.init(RefCell::new(display::build(
            panel, touch, info, cells, rng_ref, wake_btn,
        )));
        spawner.spawn(display::status_task(ui, cells).unwrap());
        ui
    };

    // Touchless (`display-keys`) build: the same PIO panel transport, but the
    // presence source is the BOOTSEL button and the screen shows the status wash
    // + one-key confirm pages (see `display_keys`). The backlight is a plain GPIO
    // held high — this build has no brightness menu, so no PWM is wired.
    #[cfg(feature = "display-keys")]
    keys_menu::load_menu_conf(&mut fs_ref.borrow_mut());
    #[cfg(feature = "display-keys")]
    let display_ui: &'static display_keys::SharedPanel = {
        use embassy_rp::gpio::{AnyPin, Level, Output};

        let Pio {
            mut common, sm0, ..
        } = Pio::new(p.PIO0, Irqs);
        let spi = display_panel::PioDisplayTx::new(
            &mut common,
            sm0,
            p.PIN_10,
            p.PIN_11,
            p.DMA_CH0,
            Irqs,
            BUILD_DISPLAY_SPI_FREQ_HZ,
        );
        // SAFETY: the display control pads (CS/DC/RST/BL) are proven disjoint from
        // every other driver's pins by the compile-time asserts above, and the
        // display-keys compile-error requires LED_KIND=none (so the LED block,
        // which shares PIO0/DMA_CH0, is compiled out).
        let cs = Output::new(unsafe { AnyPin::steal(BUILD_DISPLAY_CS) }, Level::High);
        let dc = Output::new(
            // SAFETY: a display control pad proven disjoint from every other driver's pins.
            unsafe { AnyPin::steal(BUILD_DISPLAY_DC) },
            Level::Low,
        );
        let rst = Output::new(
            // SAFETY: a display control pad proven disjoint from every other driver's pins.
            unsafe { AnyPin::steal(BUILD_DISPLAY_RST) },
            Level::High,
        );
        let bl = Output::new(
            // SAFETY: a display control pad proven disjoint from every other driver's pins.
            unsafe { AnyPin::steal(BUILD_DISPLAY_BL_PIN) },
            Level::High,
        );
        let mut damage_key_bytes = [0u8; 16];
        rsk_sdk::Rng::fill(&mut *rng_ref.borrow_mut(), &mut damage_key_bytes);
        let damage_key = [
            u64::from_le_bytes(damage_key_bytes[..8].try_into().unwrap()),
            u64::from_le_bytes(damage_key_bytes[8..].try_into().unwrap()),
        ];
        let invert = if BUILD_DISPLAY_INVERT_COLORS {
            display_panel::ColorInversion::Inverted
        } else {
            display_panel::ColorInversion::Normal
        };
        let color_order = match BUILD_DISPLAY_COLOR_ORDER {
            1 => display_panel::ColorOrder::Bgr,
            _ => display_panel::ColorOrder::Rgb,
        };
        let mut panel = display_panel::Panel::new_keys(
            spi,
            cs,
            dc,
            rst,
            damage_key,
            invert,
            color_order,
            BUILD_DISPLAY_MADCTL_SCAN,
            BUILD_DISPLAY_WIN_OFF,
        );
        // A persisted 180° screen-direction choice is applied right after the
        // panel init (the setting's editor applies it live too); the first
        // painted frame is then already the right way up.
        if keys_menu::screen_flip() {
            panel.set_scan_flip(true);
        }
        let ui = KEY_UI.init(RefCell::new(display_keys::KeysBoard::new(panel, bl)));
        // Long-running worker work (RSA keygen) draws the busy spinner through
        // this handle while it holds the thread executor.
        display_keys::register_screen(ui);
        ui
    };
    // The hardening lap is a ~30 s stall that a screen build must not hide behind
    // a black panel; the display-keys build paints the boot-check page first, runs
    // the lap, then hands the panel back to `status_task` (spawned below).
    #[cfg(feature = "display-keys")]
    if lap_needed {
        if let Ok(mut board) = display_ui.try_borrow_mut() {
            use crate::display_panel::Panel;
            let panel: &mut Panel = &mut board;
            let _ = rsk_ui::render_keys_checking(panel);
        }
        let mut fsb = fs_ref.borrow_mut();
        rsk_fs::run_at_rest_lap(&mut fsb);
        drop(fsb);
        display_keys::request_repaint();
    }
    core1::spawn(p.CORE1);

    // Standard key: BOOTSEL by default, or a dedicated `PRESENCE_PIN` GPIO button.
    // Display builds take presence from their own backend (a `PRESENCE_PIN` is
    // rejected at compile time — see the `BUILD_PRESENCE_IS_GPIO` assert above).
    #[cfg(not(any(feature = "display", feature = "display-keys")))]
    let presence_ref = {
        let presence = if BUILD_PRESENCE_IS_GPIO {
            ButtonPresence::new_gpio(BUILD_PRESENCE_PIN, BUILD_PRESENCE_ACTIVE_HIGH)
        } else {
            ButtonPresence::new_bootsel(p.BOOTSEL)
        };
        PRESENCE.init(RefCell::new(presence))
    };
    #[cfg(feature = "display")]
    let presence_ref = PRESENCE.init(RefCell::new(display::TouchPresence::new(display_ui)));
    #[cfg(feature = "display-keys")]
    let presence_ref = PRESENCE.init(RefCell::new(display_keys::KeysPresence::new(
        display_ui,
        presence::Button::Bootsel(p.BOOTSEL),
    )));
    // The ambient task now has everything it needs: the panel, the presence
    // backend (its button), the shared flash, and the device identity the
    // no-host menu reads. Spawned after the presence init — the hardening lap
    // above may still be running, but no task polls until main yields.
    #[cfg(feature = "display-keys")]
    {
        let dev = keys_menu::DeviceKeys {
            serial_id,
            serial_hash,
            mkek_source,
            release: device_release,
        };
        spawner.spawn(display_keys::status_task(display_ui, dev, fs_ref, presence_ref).unwrap());
    }
    let platform_ref = RESCUE_PLATFORM.init(RefCell::new(rescue_platform::RescuePlatform));
    let hooks_ref = DEVICE_HOOKS.init(RefCell::new(handler::DeviceHooks));
    let (kvm, kvc) = (kvmain_range(), kvcnt_range());
    let kv_total = (kvm.end - kvm.start) + (kvc.end - kvc.start);
    let fido_state_ref = FIDO_STATE.init(RefCell::new(rsk_fido::FidoState::new()));
    spawner.spawn(
        worker_task(
            WorkerInit {
                fs: fs_ref,
                rng: rng_ref,
                presence: presence_ref,
                platform: platform_ref,
                hooks: hooks_ref,
                fido_state: fido_state_ref,
                serial_id,
                serial_hash,
                mkek_source,
                devk_source,
                kv_total,
                openpgp_mfr,
            },
            spawner,
            p.USB,
            seal_restart,
        )
        .unwrap(),
    );
}

#[cortex_m_rt::entry]
fn trustzone_main() -> ! {
    trustzone::start();
    trustzone::idle()
}
