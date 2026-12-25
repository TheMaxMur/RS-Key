// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

fn display_pio() -> Emulator {
    let mut emu = Emulator::new(rp2350_emu::Config::default());
    emu.bus.atomics.set_halted(0);
    emu.bus.atomics.set_halted(1);
    const RESETS_CLR: u32 = 0x4002_3000;
    emu.bus
        .write32(RESETS_CLR, 1 << rp2350_emu::bus::RESET_PIO0, 0);
    let pio = &mut emu.bus.pio[0];
    pio.write32(0x0dc, (2 << 26) | (10 << 5), 0);
    pio.write32(0x0d8, 0xe083, 0); // SET PINDIRS, 3
    // Same two-instruction shifter and joined TX FIFO as display_panel.rs.
    pio.write32(0x048, 0x6001, 0);
    pio.write32(0x04c, 0xb042, 0);
    pio.write32(0x0dc, (1 << 29) | (1 << 20) | (10 << 10) | 11, 0);
    pio.write32(0x0cc, 1 << 12, 0);
    pio.write32(0x0d0, (1 << 30) | (8 << 25) | (1 << 17), 0);
    pio.set_sm_enabled(0, true);
    pio.step_with_pins(0);
    emu
}

#[test]
fn display_batches_keep_every_pio_edge_and_leave_the_tail_to_flush() {
    let mut emu = display_pio();
    let mut panel = Panel::default();
    command(&mut panel, COLMOD, &[RGB565]);
    command(&mut panel, CASET, &[0, 0, 0, 3]);
    command(&mut panel, RASET, &[0, 0, 0, 0]);
    command(&mut panel, RAMWR, &[]);
    assert!(panel.step_batch(&mut emu, 64).unwrap());
    let pio = &mut emu.bus.pio[0];
    for byte in [0xf8_u8, 0, 7, 0xe0, 0, 0x1f, 0xff, 0xff] {
        pio.write32(0x010, u32::from(byte) << 24, 0);
    }
    assert_eq!(panel.batch(pio, 64), None);
    panel.sample(RESET);
    assert_eq!(panel.batch(pio, 64), None);
    panel.sample(RESET | DC);
    pio.set_sm_enabled(1, true);
    assert_eq!(panel.batch(pio, 64), None);
    pio.set_sm_enabled(1, false);
    assert!(panel.step_batch(&mut emu, 64).unwrap());
    assert_eq!(emu.step_quantum, 64);
    assert_eq!(panel.writes, 2);
    assert!(panel.step_batch(&mut emu, 64).unwrap());
    assert!(!panel.step_batch(&mut emu, 64).unwrap());
    assert_eq!(emu.bus.pio[0].sm_enabled_mask(), 1);
    assert_eq!(panel.writes, 3);
    emu.step_quantum = 1;
    for _ in 0..33 {
        emu.step().unwrap();
        panel.sample(RESET | DC | (u64::from(emu.bus.pio[0].pad_out) & (CLK | MOSI)));
    }
    assert_eq!(&panel.pixels[..4], &[0xf800, 0x07e0, 0x001f, 0xffff]);
    assert_eq!(panel.writes, 4);
    assert_eq!(panel.error, None);
}

fn send(panel: &mut Panel, data: bool, bytes: &[u8]) {
    let pins = RESET | if data { DC } else { 0 };
    panel.sample(pins);
    for byte in bytes {
        for bit in (0..8).rev() {
            let pins = pins | if byte & (1 << bit) != 0 { MOSI } else { 0 };
            panel.sample(pins);
            panel.sample(pins | CLK);
        }
    }
    panel.sample(pins | CS);
}

#[test]
fn address_order_sleep_and_inversion_do_not_change_gram_color_bytes() {
    for madctl in [0, MV, MX, MY, MV | MX | MY] {
        let mut panel = Panel::default();
        command(&mut panel, MADCTL, &[madctl]);
        command(&mut panel, COLMOD, &[RGB565]);
        command(&mut panel, CASET, &[0, 3, 0, 3]);
        command(&mut panel, RASET, &[0, 7, 0, 7]);
        command(&mut panel, RAMWR, &[0xF8, 0]);
        let (mut x, mut y) = if madctl & MV != 0 { (7, 3) } else { (3, 7) };
        if madctl & MX != 0 {
            x = WIDTH - 1 - x;
        }
        if madctl & MY != 0 {
            y = HEIGHT - 1 - y;
        }
        assert_eq!(panel.pixels[y * WIDTH + x], 0xF800);
        command(&mut panel, SLPOUT, &[]);
        command(&mut panel, DISPON, &[]);
        command(&mut panel, INVON, &[]);
        assert!(panel.inverted && !panel.sleeping && panel.enabled);
        command(&mut panel, SLPIN, &[]);
        command(&mut panel, DISPOFF, &[]);
        command(&mut panel, INVOFF, &[]);
        assert!(!panel.inverted && panel.sleeping && !panel.enabled);
        assert_eq!(panel.pixels[y * WIDTH + x], 0xF800);
        assert_eq!(panel.error, None);
    }
}

#[test]
fn chip_select_discards_a_partial_byte_and_clock_levels_do_not_repeat_bits() {
    let mut panel = Panel::default();
    panel.sample(RESET);
    panel.sample(RESET | CLK);
    panel.sample(RESET | CLK);
    panel.sample(RESET | CS);
    assert_eq!(panel.bytes, 0);
    command(&mut panel, SLPOUT, &[]);
    assert!(!panel.sleeping);
    assert_eq!(panel.bytes, 1);
    assert_eq!(panel.error, None);
}

#[test]
fn malformed_parameters_fail_before_the_next_command_can_hide_them() {
    for (cmd, params) in [
        (CASET, &[0, 3][..]),
        (COLMOD, &[RGB565, RGB565][..]),
        (MADCTL, &[8][..]),
        (RAMWR, &[0xF8][..]),
    ] {
        let mut panel = Panel::default();
        command(&mut panel, COLMOD, &[RGB565]);
        command(&mut panel, cmd, params);
        command(&mut panel, DISPON, &[]);
        assert!(panel.error.is_some(), "command {cmd:#x}");
        assert_eq!(panel.writes, 0);
    }
}

fn command(panel: &mut Panel, command: u8, params: &[u8]) {
    send(panel, false, &[command]);
    send(panel, true, params);
}

#[test]
fn serial_commands_and_split_pixel_bands_reach_the_named_window() {
    let mut panel = Panel::default();
    command(&mut panel, 0x11, &[]);
    command(&mut panel, 0x29, &[]);
    command(&mut panel, 0x3A, &[0x55]);
    command(&mut panel, 0x2A, &[0, 3, 0, 4]);
    command(&mut panel, 0x2B, &[0, 7, 0, 7]);
    command(&mut panel, 0x2C, &[0xF8]);
    send(&mut panel, true, &[0, 0x07, 0xE0]);
    assert!(!panel.sleeping && panel.enabled);
    assert_eq!(
        &panel.pixels[7 * WIDTH + 3..7 * WIDTH + 5],
        &[0xF800, 0x07E0]
    );
    assert_eq!(panel.pixels.iter().filter(|p| **p != 0).count(), 2);
    assert_eq!(panel.writes, 2);
    assert_eq!(panel.error, None);
    panel.sample(0);
    assert!(panel.sleeping && !panel.enabled);
    assert!(panel.pixels.iter().all(|p| *p == 0));
}

#[test]
fn an_invalid_window_or_pixel_format_is_an_explicit_model_error() {
    for format in [0, 0x55] {
        let mut panel = Panel::default();
        command(&mut panel, 0x3A, &[format]);
        command(&mut panel, 0x2A, &[0, 240, 0, 240]);
        command(&mut panel, 0x2C, &[0, 1]);
        assert!(panel.error.is_some());
        assert_eq!(panel.writes, 0);
    }
}

#[test]
fn sampling_returns_to_one_cycle_for_the_entire_selected_transfer() {
    let mut p = Panel::default();
    assert_eq!(p.quantum(64, false, true), 64);
    assert_eq!(p.quantum(64, false, false), 1);
    p.sample(RESET | CS);
    assert_eq!(p.quantum(64, true, false), 64);
    assert_eq!(p.quantum(64, false, false), 4);
    assert_eq!(p.quantum(3, false, false), 3);
    for edge in [0, CLK, 0, CLK] {
        p.sample(RESET | edge);
        assert_eq!(p.quantum(64, true, false), 1);
        assert_eq!(p.quantum(64, false, false), 1);
    }
    assert_eq!(p.bits, 2);
}

#[test]
fn only_the_firmwares_own_shifter_is_batched() {
    let idle = |pio: &mut PioBlock| {
        let mut panel = Panel::default();
        panel.sample(RESET | CS);
        panel.batch(pio, 64)
    };
    let mut emu = display_pio();
    assert_eq!(idle(&mut emu.bus.pio[0]), Some(Batch::Starved(64)));
    // Each register the batch assumes, one step away from what the firmware sets.
    for (offset, value) in [
        (0x048, 0x6002),
        (0x04c, 0xa042),
        (0x0c8, 2 << 16),
        (0x0cc, 2 << 12),
        (0x0cc, (1 << 12) | (1 << 30)),
        (0x0d0, (1 << 30) | (16 << 25) | (1 << 17)),
        (0x0d0, (1 << 30) | (8 << 25) | (1 << 19) | (1 << 17)),
        (0x0dc, (1 << 29) | (1 << 20) | (10 << 10) | 12),
    ] {
        let mut emu = display_pio();
        let pio = &mut emu.bus.pio[0];
        pio.write32(offset, value, 0);
        assert_eq!(idle(pio), None, "register {offset:#x} = {value:#x}");
    }
}

/// Pixels DMA moves from SRAM into the shifter, `most` cycles to a step, while
/// core 0 sleeps or computes. Returns when the last byte left SRAM.
fn paint(bytes: u32, most: Option<u32>, busy: bool) -> (Panel, u64) {
    const DMA: u32 = 0x5000_0000;
    const DMA_IRQ_0: u32 = 10;
    let mut emu = display_pio();
    emu.bus
        .write32(0x4002_3000, 1 << rp2350_emu::bus::RESET_DMA, 0);
    for at in 0..bytes {
        let byte = (at * 73 + at / 251) as u8;
        emu.bus.memory.sram_write8(0x100 + at, byte);
    }
    if busy {
        // adds r0, #1; b .-2
        emu.bus.memory.sram_write32(0x8000, 0xE7FD_3001);
        emu.core_mut(0).regs.xpsr = 1 << 24;
        emu.core_mut(0).regs.set_pc(0x2000_8000);
        emu.bus.atomics.clear_halted(0);
    }
    let mut panel = Panel::default();
    command(&mut panel, COLMOD, &[RGB565]);
    command(&mut panel, CASET, &[0, 0, 0, 239]);
    command(&mut panel, RASET, &[0, 0, 0, 63]);
    command(&mut panel, RAMWR, &[]);
    panel.sample(RESET | DC);
    emu.bus.write32(DMA + 0x404, 1, 0);
    emu.bus.write32(DMA, 0x2000_0100, 0);
    emu.bus.write32(DMA + 4, 0x5020_0010, 0);
    emu.bus.write32(DMA + 8, bytes, 0);
    emu.bus.write32(DMA + 0xc, 1 | 1 << 4, 0);
    let mut finished = 0;
    let mut cycles = 0;
    while panel.writes < u64::from(bytes) / 2 {
        assert!(cycles < 40 * u64::from(bytes), "{} pixels", panel.writes);
        if !most.is_some_and(|most| panel.step_batch(&mut emu, most).unwrap()) {
            emu.step_quantum = 1;
            emu.burst = 0;
            emu.step().unwrap();
            let pads = u64::from(emu.bus.pio[0].pad_out);
            panel.sample(RESET | DC | (pads & (CLK | MOSI)));
        }
        cycles += u64::from(emu.elapsed);
        if finished == 0 && emu.bus.atomics.irq_pending_load(0) & 1 << DMA_IRQ_0 != 0 {
            finished = cycles;
        }
    }
    (panel, finished)
}

#[test]
fn a_painting_in_long_steps_has_the_same_pixels_and_ends_on_time() {
    for busy in [false, true] {
        let (exact, end) = paint(30_000, None, busy);
        for most in [16, 40, 64, 1024] {
            let (fast, ended) = paint(30_000, Some(most), busy);
            assert_eq!(fast.error, None);
            assert!(fast.pixels == exact.pixels, "steps of {most}");
            assert_eq!(fast.bytes, exact.bytes);
            // A step of slack at each end, out of 480000 cycles.
            let slack = 256 + 2 * if busy { BURST } else { most };
            assert!(
                ended.abs_diff(end) <= u64::from(slack),
                "{ended} instead of {end}, steps of {most}, busy {busy}"
            );
        }
    }
}
