// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! `cfbk-emu` — the cfb-Key applet stack on a socket, with no hardware under it.
//!
//! It runs the same `crates/cfbk-*` code a real key runs, so a host tool can
//! drive FIDO2/U2F, PIV, OpenPGP, OATH and the rescue interface without a board.
//! It is a development and CI tool, **not** a security key: there is no secure
//! boot, no OTP root, no fuses, no tamper resistance, and the seed sits in a
//! file. What it emulates is behaviour, not the device.
//!
//! ```text
//! cfbk-emu raw --store ./my.store --touch
//! ```

#[cfg(not(native_worker))]
mod app;
mod bcd;
mod button;
mod ccid;
mod commands;
mod device;
mod display;
mod hid;
#[cfg(not(native_worker))]
mod image;
mod native_bus;
mod native_info;
mod otp_kbd;
mod park;
#[cfg(test)]
mod pin_client;
mod pinpad;
mod platform;
mod presence;
mod rng;
#[cfg(feature = "security-trace")]
mod security_trace;
mod shots;
mod signals;
mod store;
mod surface;
mod taps;
mod usb_port;
mod usb_profile;
mod usbip;
mod usbip_driver;
mod usbip_server;
mod usbip_stack;
#[cfg(unix)]
mod usbredir;

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use device::Config;
use presence::PresenceMode;
use signals::Signals;

const DEFAULT_FIDO_PORT: u16 = 7799;
const DEFAULT_CCID_PORT: u16 = 7800;

/// The emulator's own serial. Deliberately not a chip id shape a real board can
/// produce: everything a device derives — the OpenPGP AID, the seal context, the
/// Management serial — keys off this, and emulator-made material must be
/// recognisable as such.
const DEFAULT_SERIAL: [u8; 8] = *b"\x52\x53\x4bEMU\x00\x01";

/// Reported store and flash sizes. The applets only ever report these back.
const KV_TOTAL: u32 = 512 * 1024;
const FLASH_SIZE: u32 = 4 * 1024 * 1024;

const USAGE: &str = "\
cfbk-emu — cfb-Key software emulator (no hardware)

usage: cfbk-emu raw [options]

  --host <addr>       bind address (default 127.0.0.1)
  --fido-port <n>     CTAPHID port, 0 disables (default 7799)
  --ccid-port <n>     APDU/card port, 0 disables (default 7800)
  --store <path>      persist the file system here (default: memory only)
  --touch             ask for every user presence on the terminal
  --auto-touch-ms <n> mark presence pending, then approve it after n milliseconds
  --display           open the trusted display in a window; presence is an
                      on-screen hold, exactly as on a screen board
  --headless          run a display without opening an SDL window
  --panel-socket PATH serve only display and touch operations in a private directory
  --panel-stdio       serve the same panel protocol over inherited stdin and stdout
  --taps <file>       drive that panel from a script instead of the mouse: one
                      contact per line, `x,y[,hold_ms[,gap_ms]]`, # comments
  --taps-port <n>     drive it from a socket instead, same grammar one line at a
                      time plus `settle`; each line is answered `ok` once the pad
                      has room, so a test suite can keep the finger in step with
                      the commands it sends
  --screenshots <dir> write the docs' display screens as PNGs and exit
  --usbip [addr]      serve USB/IP (default 127.0.0.1:3240) so a Linux host can
                      attach the emulator as a REAL USB device
  --capabilities      print the launcher compatibility record as JSON
  --usbredir <path>   expose the key to QEMU on a Unix socket (TCP ports off by default)
  --trace             log every command and its status
  --security-trace <file>
                      write raw security snapshots as JSONL for formal replay
  --yubico            present the Yubico identity: USB VID/PID and descriptor
                      strings, the ATR, and the OpenPGP AID vendor, as the
                      VIDPID=Yubikey5 build does. ykman looks for that VID.
  --power-cut <n>     cut the flash's power after n bytes of writes; every op
                      after that fails, as it does on a chip that lost its supply
  --seed <hex>        seed the DRBG deterministically — every key becomes
                      predictable; for reproducible tests only
  --serial <16 hex>   device serial (default 52534b454d550001)
  --image <elf>       serve that firmware ELF on an emulated RP2350 instead of
                      the applet stack, booted through the real bootrom, on the
                      same ports. --store is then the whole 4 MB flash, its OTP
                      beside it in <store>.otp; --seed feeds the TRNG, --serial
                      is the chip id, and --touch presses BOOTSEL
  --clock <mode>      --image timer source: cycles (default) or usb for a
                      live --usbip or --usbredir connection
  --rom <file>        the bootrom --image boots (default: picoem's pinned A4)
  --inspect-port <n>  image laboratory socket on loopback: stack, SRAM and
                      power-cut probes (disabled by default)
  -h, --help          this
";

#[derive(Clone)]
enum UsbExport {
    Owner,
    Ip(String),
    #[cfg(unix)]
    Redir(PathBuf),
}

impl UsbExport {
    fn serve(self, mut port: impl usbip_server::Backend + Send + 'static) {
        std::thread::spawn(move || match self {
            Self::Owner => native_bus::install(port),
            Self::Ip(addr) => {
                if let Err(e) = usbip_server::listen(&addr, &mut port) {
                    eprintln!("emu: cannot serve USB/IP on {addr}: {e}");
                }
            }
            #[cfg(unix)]
            Self::Redir(path) => {
                if let Err(e) = usbredir::listen(&path, &mut port) {
                    die(&format!("cannot serve usbredir on {}: {e}", path.display()));
                }
            }
        });
    }
}

fn owner_closed() {
    if std::env::var_os("CFBK_EMU_OWNED").is_some() {
        std::process::exit(0);
    }
}

fn main() {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().is_some_and(|s| s == "__native-info") {
        println!("{}", native_info::identity());
        return;
    }
    if args.peek().is_some_and(|s| s == "raw") {
        args.next();
        raw(args);
        return;
    }
    #[cfg(native_worker)]
    die("private worker requires cfbk-emu");
    #[cfg(not(native_worker))]
    if let Err(e) = app::launch() {
        eprintln!("cfbk-emu: {e:#}");
        std::process::exit(1);
    }
}

fn raw(mut args: std::iter::Peekable<impl Iterator<Item = String>>) {
    let mut host = String::from("127.0.0.1");
    let mut fido_port = None;
    let mut ccid_port = None;
    let mut usb = (std::env::var_os("CFBK_EMU_OWNER_BUS").is_some()
        && std::env::var_os("CFBK_EMU_OWNED").is_some())
    .then_some(UsbExport::Owner);
    let mut cfg = Config {
        store: None,
        presence: PresenceMode::Instant,
        display: false,
        seed: None,
        serial: DEFAULT_SERIAL,
        kv_total: KV_TOTAL,
        flash_size: FLASH_SIZE,
        trace: false,
        security_trace: None,
        yubico: false,
        power_cut: None,
    };
    let mut touch = false;
    let mut auto_touch = None;
    let mut tap_script = None;
    let mut tap_port = None;
    let mut image: Option<PathBuf> = None;
    let mut rom: Option<PathBuf> = None;
    #[cfg(not(native_worker))]
    let mut clock = image::Clock::Cycles;
    let mut inspect_port = None;
    let mut headless = false;
    let mut panel_socket: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .unwrap_or_else(|| die(&format!("{name} needs a value")))
        };
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return;
            }
            "--host" => host = value("--host"),
            "--fido-port" => fido_port = Some(parse_port(&value("--fido-port"))),
            "--ccid-port" => ccid_port = Some(parse_port(&value("--ccid-port"))),
            "--store" => cfg.store = Some(value("--store").into()),
            "--capabilities" => {
                println!(
                    r#"{{"api":1,"arch":"{}","os":"{}","events":2,"panel":1,"version":"{}"}}"#,
                    std::env::consts::ARCH,
                    std::env::consts::OS,
                    option_env!("CFBK_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
                );
                return;
            }
            "--touch" => touch = true,
            "--auto-touch-ms" => auto_touch = Some(parse_millis(&value("--auto-touch-ms"))),
            "--display" => cfg.display = true,
            "--headless" => headless = true,
            "--panel-socket" | "--panel-stdio" if panel_socket.is_some() => {
                die("choose one panel channel")
            }
            "--panel-socket" => panel_socket = Some(value("--panel-socket").into()),
            "--panel-stdio" => panel_socket = Some("-".into()),
            "--taps" => tap_script = Some(read_taps(&value("--taps"))),
            "--taps-port" => tap_port = Some(parse_port(&value("--taps-port"))),
            // Renders and exits: no store, no sockets, nothing to serve.
            "--screenshots" => shots::run(&value("--screenshots")),
            "--usbip" | "--usbredir" if usb.is_some() => die("choose one USB export"),
            #[cfg(unix)]
            "--usbredir" => {
                let path = value("--usbredir");
                if path.is_empty() || path.starts_with('-') {
                    die("--usbredir needs a value");
                }
                usb = Some(UsbExport::Redir(path.into()));
            }
            "--usbip" => {
                usb = Some(UsbExport::Ip(match args.next_if(|a| !a.starts_with('-')) {
                    Some(a) => a,
                    _ => format!("127.0.0.1:{}", usbip::PORT),
                }))
            }
            "--trace" => cfg.trace = true,
            "--security-trace" => cfg.security_trace = Some(value("--security-trace").into()),
            "--yubico" => cfg.yubico = true,
            "--power-cut" => cfg.power_cut = Some(parse_u32(&value("--power-cut"))),
            "--seed" => cfg.seed = Some(parse_hex(&value("--seed"), None)),
            "--serial" => {
                let raw = parse_hex(&value("--serial"), Some(8));
                cfg.serial.copy_from_slice(&raw);
            }
            "--image" => image = Some(value("--image").into()),
            #[cfg(not(native_worker))]
            "--clock" => {
                clock = match value("--clock").as_str() {
                    "cycles" => image::Clock::Cycles,
                    "usb" => image::Clock::Usb,
                    _ => die("--clock expects cycles or usb"),
                };
            }
            "--rom" => rom = Some(value("--rom").into()),
            "--inspect-port" => inspect_port = Some(parse_port(&value("--inspect-port"))),
            other => die(&format!("unknown argument {other:?}\n\n{USAGE}")),
        }
    }

    let tcp = matches!(usb, None | Some(UsbExport::Ip(_)));
    let fido_port = fido_port.unwrap_or(if tcp { DEFAULT_FIDO_PORT } else { 0 });
    let ccid_port = ccid_port.unwrap_or(if tcp { DEFAULT_CCID_PORT } else { 0 });
    if fido_port == 0 && ccid_port == 0 && usb.is_none() {
        die("all transports are disabled — nothing to serve");
    }
    #[cfg(not(native_worker))]
    if clock == image::Clock::Usb && (image.is_none() || usb.is_none() || inspect_port.is_some()) {
        die("--clock usb requires --image with USB export and no inspection");
    }
    if panel_socket.is_some()
        && (!cfg.display
            || !headless
            || touch
            || tap_script.is_some()
            || tap_port.is_some()
            || inspect_port.is_some())
    {
        die("--panel-socket requires --display --headless and exclusive input");
    }
    if !cfg!(feature = "raw-sdl") && cfg.display && !headless {
        die("use cfbk-emu gui --board display, or build raw with raw-sdl");
    }
    if headless && (!cfg.display || (image.is_none() && panel_socket.is_none())) {
        die("--headless requires --image and --display or --display and --panel-socket");
    }
    if auto_touch.is_some() && (touch || cfg.display) {
        die("--auto-touch-ms is mutually exclusive with --touch and --display");
    }
    if tap_script.is_some() && !cfg.display {
        die("--taps drives the trusted display's pad — add --display");
    }
    if tap_port.is_some() && !cfg.display {
        die("--taps-port drives the trusted display's pad — add --display");
    }
    // One finger. A queued script is fire-and-forget and the socket is a
    // rendezvous, so together the file's contacts would race the suite's.
    if tap_script.is_some() && tap_port.is_some() {
        die("--taps and --taps-port are two fingers on one pad — pick one");
    }
    cfg.presence = if touch {
        PresenceMode::Terminal
    } else if let Some(delay) = auto_touch {
        PresenceMode::Delayed(delay)
    } else {
        PresenceMode::Instant
    };
    if cfg.seed.is_some() {
        eprintln!("emu: DETERMINISTIC SEED — every key this run mints is predictable");
    }
    #[cfg(native_worker)]
    if image.is_some() {
        die("native worker cannot boot firmware")
    }
    #[cfg(not(native_worker))]
    if let Some(image) = image {
        refuse_for_image(&cfg, auto_touch.is_some());
        let opts = image::Options {
            image,
            clock,
            rom,
            store: cfg.store,
            host,
            fido_port,
            ccid_port,
            usb,
            touch,
            seed: cfg.seed,
            serial: cfg.serial,
            trace: cfg.trace,
            inspect_port,
            display: cfg.display,
            headless,
            panel_socket,
            taps: tap_script.unwrap_or_default(),
            taps_port: tap_port,
        };
        if let Err(e) = image::run(opts) {
            die(&e);
        }
        return;
    }
    if rom.is_some() {
        die("--rom is the bootrom --image boots — add --image");
    }
    if inspect_port.is_some() {
        die("--inspect-port inspects a firmware image — add --image");
    }

    if std::env::var_os("CFBK_EMU_OWNED").is_some()
        && std::env::var_os("CFBK_EMU_OWNER_BUS").is_none()
    {
        println!("!{}", native_info::identity());
    }
    let (jobs_tx, jobs_rx) = device::job_queue();
    let signals = Arc::new(Signals::default());

    // The terminal is the only input the prompt has, so it is read once, here,
    // and handed to the device thread — two readers of stdin would race for the
    // same line.
    let lines = (cfg.presence == PresenceMode::Terminal).then(|| {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut input = std::io::stdin().lock();
            while let Some(line) = native_bus::read(&mut input) {
                let line = line.trim_end_matches(['\r', '\n']).to_owned();
                if button::enabled() && button::input(&line) {
                    continue;
                }
                if tx.send(line).is_err() {
                    return;
                }
            }
            owner_closed();
        });
        rx
    });

    if fido_port != 0 {
        let listener = bind(&host, fido_port, "fido");
        let shared = Arc::new(hid::Shared {
            jobs: jobs_tx.clone(),
            signals: signals.clone(),
            cids: Mutex::new(cfbk_usb::ctaphid::CidAllocator::new()),
            lock: Mutex::new(cfbk_usb::ctaphid::ChannelLock::default()),
            boot: Instant::now(),
        });
        eprintln!("emu: CTAPHID on {host}:{fido_port} (64-byte reports, both ways)");
        std::thread::spawn(move || listen_hid(listener, shared));
    }
    if ccid_port != 0 {
        let listener = bind(&host, ccid_port, "ccid");
        let jobs = jobs_tx.clone();
        // The same rule the firmware applies to its effective VID: a default build
        // must not answer with a YubiKey's ATR, and a Yubico-identity one must.
        let atr: &'static [u8] = if cfg.yubico {
            cfbk_usb::ccid::ATR_YUBIKEY
        } else {
            cfbk_usb::ccid::ATR_CFBKEY
        };
        eprintln!(
            "emu: CCID messages on {host}:{ccid_port} ({} identity)",
            if cfg.yubico { "Yubico" } else { "cfb-Key" }
        );
        std::thread::spawn(move || ccid::listen(listener, jobs, atr));
    }
    // The USB stack needs a sender of its own and is started below (after the
    // last `cfg` read), so its clone is taken here — before the original is
    // dropped, which is what lets the device thread's loop end when every
    // transport has gone.
    let usbip_jobs = jobs_tx.clone();
    drop(jobs_tx);

    if let Some(export) = usb {
        // Its own thread, holding the USB stack's executor: the device thread runs
        // the applets, this one runs the transports, exactly as the board splits
        // them across two executors.
        let jobs = usbip_jobs;
        let signals = signals.clone();
        let yubico = cfg.yubico;
        std::thread::spawn(move || usbip_stack::serve(export, jobs, signals, yubico, cfg.display));
    }

    // The socket's pad: a bound of ONE, so `send` returns once the panel has
    // taken the contact before it and the `ok` a suite reads means the finger has
    // landed. `--taps`' queue below is the other trade — no writer thread, no
    // feedback either.
    let socket_taps = tap_port.map(|port| {
        let listener = TcpListener::bind((host.as_str(), port))
            .unwrap_or_else(|e| die(&format!("cannot bind the tap port {host}:{port}: {e}")));
        eprintln!("emu: the pad takes contacts on {host}:{port}; the mouse is disabled");
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::spawn(move || taps::serve(listener, tx));
        taps::TapPad::new(rx)
    });

    // The script is queued whole and played back at the flow's own poll cadence,
    // so a `--taps` run needs no writer thread behind it.
    let taps = tap_script.map(|script| {
        // The pad has no way to say "spent" — a finished script and a paused one
        // read alike — so say it here, where it is still actionable.
        eprintln!(
            "emu: {} scripted contacts; the mouse is disabled for this run, and \
             the panel stops responding once they are spent",
            script.len()
        );
        let (tx, rx) = mpsc::channel();
        for tap in script {
            let _ = tx.send(tap);
        }
        taps::TapPad::new(rx)
    });

    device::run(
        cfg,
        jobs_rx,
        signals,
        lines,
        taps.or(socket_taps),
        panel_socket,
    );
}

/// What `--image` has no use for, refused by name: the image carries its own
/// presence and identity, and the snapshots are the applet backend's.
#[cfg(not(native_worker))]
fn refuse_for_image(cfg: &Config, auto_touch: bool) {
    let refused = [
        (
            auto_touch,
            "--auto-touch-ms: presence is the image's — a `--features no-touch` build confirms it, --touch presses BOOTSEL",
        ),
        (
            cfg.security_trace.is_some(),
            "--security-trace snapshots the applet backend's state, which an image keeps to itself",
        ),
        (
            cfg.yubico,
            "--yubico: the identity is built into the image (VIDPID=Yubikey5)",
        ),
        (
            cfg.power_cut.is_some(),
            "--power-cut is not modelled on the image's flash",
        ),
    ];
    for (given, why) in refused {
        if given {
            die(why);
        }
    }
}

/// Read and parse a `--taps` script, refusing a malformed or empty one up front
/// rather than handing back a panel nothing can ever touch.
fn read_taps(path: &str) -> Vec<taps::Tap> {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| die(&format!("cannot read the tap script {path:?}: {e}")));
    let taps = taps::parse_script(&text).unwrap_or_else(|e| die(&e));
    if taps.is_empty() {
        die(&format!("the tap script {path:?} has no contacts"));
    }
    taps
}

fn listen_hid(listener: TcpListener, shared: Arc<hid::Shared>) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let shared = shared.clone();
        std::thread::spawn(move || {
            if let Err(e) = hid::serve(stream, shared) {
                eprintln!("emu: fido client: {e}");
            }
        });
    }
}

pub(crate) fn factory_listener(host: &str, port: u16, kind: &str) -> std::io::Result<TcpListener> {
    if std::env::var_os("CFBK_EMU_FACTORY").is_none() {
        return TcpListener::bind((host, port));
    }
    let l = TcpListener::bind(("127.0.0.1", 0))?;
    println!("{kind} {}", l.local_addr()?.port());
    Ok(l)
}
fn bind(host: &str, port: u16, what: &str) -> TcpListener {
    factory_listener(host, port, what)
        .unwrap_or_else(|e| die(&format!("cannot bind the {what} port {host}:{port}: {e}")))
}

fn parse_u32(s: &str) -> u32 {
    s.parse()
        .unwrap_or_else(|_| die(&format!("not a byte count: {s:?}")))
}

fn parse_port(s: &str) -> u16 {
    s.parse()
        .unwrap_or_else(|_| die(&format!("not a port: {s:?}")))
}

fn parse_millis(s: &str) -> std::time::Duration {
    let millis: u64 = s
        .parse()
        .unwrap_or_else(|_| die(&format!("not a positive millisecond delay: {s:?}")));
    if millis == 0 {
        die("auto-touch delay must be positive");
    }
    std::time::Duration::from_millis(millis)
}

/// Decode hex, optionally demanding an exact byte length.
fn parse_hex(s: &str, want: Option<usize>) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        die(&format!("not hex: {s:?}"));
    }
    let out: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("checked above"))
        .collect();
    match want {
        Some(n) if out.len() != n => die(&format!("expected {n} bytes of hex, got {}", out.len())),
        _ => out,
    }
}

fn die(msg: &str) -> ! {
    eprintln!("cfbk-emu: {msg}");
    std::process::exit(2)
}
