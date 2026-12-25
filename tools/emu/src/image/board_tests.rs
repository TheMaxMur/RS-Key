// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

fn board() -> Board {
    board_with_taps(Vec::new())
}

#[test]
fn live_display_paces_usb_without_advancing_panel_time() {
    let mut b = board_with_taps(vec![crate::taps::Tap::at(10, 10)]);
    let chip = b.chip.now_ns();
    b.origin = Instant::now() - Duration::from_secs(2);
    b.opts.clock = Clock::Usb;
    assert_eq!(b.bus_ns(), chip);
    let (rets, _) = mpsc::channel();
    b.request(Request::UsbipAttach { rets }, false);
    assert!(b.bus_ns() >= 2_000_000_000);
    assert_eq!(b.chip.now_ns(), chip);
    b.opts.clock = Clock::Cycles;
    assert_eq!(b.bus_ns(), chip);
}

#[test]
fn button_tracks_the_shared_led_and_releases_on_restart() {
    let mut b = board();
    let address = inspect::SRAM_BASE;
    for (state, waiting) in [
        (cfbk_led::STATUS_PROCESSING, false),
        (cfbk_led::STATUS_TOUCH, true),
    ] {
        b.chip.plant_sram(address, &[state]);
        b.indicate(b.chip.touch_indicator(address));
        assert_eq!(b.touch_asked, waiting);
    }
    b.power_up(None).unwrap();
    assert!(!b.touch_asked);
}

fn board_with_taps(taps: Vec<crate::taps::Tap>) -> Board {
    let image = std::env::temp_dir().join(format!(
        "cfbk-emu-board-{}-{:?}.elf",
        std::process::id(),
        std::thread::current().id()
    ));
    let mut elf = [0; 52];
    elf[..6].copy_from_slice(&[0x7F, b'E', b'L', b'F', 1, 1]);
    std::fs::write(&image, elf).unwrap();
    let result = Board::new(Options {
        clock: Clock::Cycles,
        image: image.clone(),
        rom: None,
        store: None,
        host: "127.0.0.1".into(),
        fido_port: 0,
        ccid_port: 0,
        usb: None,
        touch: false,
        seed: Some(vec![0; 32]),
        serial: *b"\x52\x53\x4bEMU\0\x01",
        trace: false,
        inspect_port: None,
        display: !taps.is_empty(),
        headless: true,
        panel_socket: None,
        taps,
        taps_port: None,
    });
    std::fs::remove_file(image).unwrap();
    result.unwrap()
}

#[test]
fn local_display_first_attach_keeps_the_boot_but_detach_still_cycles_power() {
    let mut b = board_with_taps(vec![crate::taps::Tap::at(10, 10)]);
    b.opts.clock = Clock::Usb;
    b.local_display = true;
    let mut descriptor = vec![0; 18];
    descriptor[..2].copy_from_slice(&[18, 1]);
    let dev = Device::new(descriptor, vec![9, 2, 9, 0, 0, 1, 0, 128, 50]).unwrap();
    b.configure = b.next_report(dev.clone(), Vec::new(), 0);
    assert!(matches!(b.configure, Configure::AwaitingHost));
    assert!(b.fido_in.is_none());
    let (rets, _) = mpsc::channel();
    assert_eq!(b.request(Request::UsbipAttach { rets }, false), None);
    assert!(matches!(b.configure, Configure::Idle));
    assert!(matches!(b.owner, Owner::Usbip { .. }));
    assert_eq!(b.device.as_ref().unwrap().config, dev.config);
    assert_eq!(
        b.request(Request::UsbipDetach, false),
        Some(End::PowerCycle)
    );
    b.power_up(None).unwrap();
    b.configure = b.next_report(dev, Vec::new(), 0);
    assert!(matches!(b.configure, Configure::SetConfig { .. }));
    let (rets, _) = mpsc::channel();
    assert_eq!(
        b.request(Request::UsbipAttach { rets }, false),
        Some(End::PowerCycle)
    );
}

#[test]
fn transport_handover_preserves_bootloader_but_a_replug_cold_boots() {
    let mut board = board();
    for (mode, expected) in [
        (BootMode::Image, End::PowerCycle),
        (BootMode::UsbBootloader, End::Warm { bootsel: true }),
    ] {
        board.boot_mode = mode;
        let (rets, _) = mpsc::channel();
        assert_eq!(
            board.request(Request::UsbipAttach { rets }, false),
            Some(expected)
        );
        assert!(matches!(board.owner, Owner::Usbip { .. }));
        let expected = board.boot_mode.handover();
        assert_eq!(board.request(Request::UsbipDetach, false), Some(expected));
        assert!(matches!(board.owner, Owner::Sockets));
        let (done, _) = mpsc::channel();
        assert_eq!(
            board.request(Request::Replug { done }, false),
            Some(End::PowerCycle)
        );
    }
    board.bootsel = true;
    assert!(matches!(
        board.stopped(Stop::Nsboot(String::new())),
        Flow::Run
    ));
    assert!(matches!(board.boot_mode, BootMode::UsbBootloader));
    assert!(!board.bootsel);
    board.announced = true;
    board.power_up(None).unwrap();
    assert!(matches!(board.boot_mode, BootMode::Image));
    assert!(!board.announced);
}

#[test]
fn a_tap_script_owns_the_finger_across_an_image_reboot() {
    let mut board = board_with_taps(vec![crate::taps::Tap::at(10, 10)]);
    let input = board.display_input.clone().unwrap();
    assert!(input.lock().unwrap().pad.is_some());
    assert_eq!(
        board.inspect(
            Command::PanelTouch {
                x: 10,
                y: 10,
                hold_ms: 800
            },
            false
        ),
        Err("scripted pad owns the touch input".into())
    );
    board.power_up(None).unwrap();
    assert!(Arc::ptr_eq(board.chip.touch.as_ref().unwrap(), &input));
    assert!(input.lock().unwrap().pad.is_some());
    assert_eq!(
        board.inspect(Command::PanelRelease, false),
        Err("scripted pad owns the touch input".into())
    );
}

#[test]
fn panel_distinguishes_the_export_boot_from_the_usb_host_boot() {
    let mut b = board_with_taps(vec![crate::taps::Tap::at(10, 10)]);
    let before = b.inspect(Command::Panel, false).unwrap();
    assert!(before.contains("usb_host=false power_ups=1"));
    b.opts.panel_socket = Some("screen".into());
    let input = b.display_input.clone().unwrap();
    input.lock().unwrap().hold(10, 10, u64::MAX);
    assert!(
        b.inspect(Command::Panel, false)
            .unwrap()
            .contains("touch_pending=true")
    );
    let (rets, _) = mpsc::channel();
    assert_eq!(
        b.request(Request::UsbipAttach { rets }, false),
        Some(End::PowerCycle)
    );
    b.power_up(None).unwrap();
    let after = b.inspect(Command::Panel, false).unwrap();
    assert!(after.contains("usb_host=true power_ups=2"));
    assert!(after.contains("touch_pending=false"));
    assert_eq!(input.lock().unwrap().point, None);
}

#[test]
fn redirected_reset_keeps_power_and_invalidates_the_button() {
    let mut b = board();
    let (rets, _) = mpsc::channel();
    b.request(Request::UsbipAttach { rets }, false);
    b.touch_asked = true;
    let boots = b.power_ups;
    assert_eq!(b.request(Request::UsbReset, false), None);
    assert!(!b.touch_asked);
    assert_eq!(boots, b.power_ups);
    assert!(matches!(b.owner, Owner::Usbip { .. }));
}
