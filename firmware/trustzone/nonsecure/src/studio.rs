// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! CDC serial carries native ZMK Studio framing; it has no Secure commands.

use embassy_usb::class::cdc_acm::{CdcAcmClass, Receiver, Sender, State};
use rsk_keyboard::bridge::UartQueue;
use static_cell::StaticCell;

struct SendReceiver(Receiver<'static, super::Drv>);
// SAFETY: moved once to Core1's NS interrupt executor; CDC state is never accessed by Zephyr.
unsafe impl Send for SendReceiver {}
struct SendSender(Sender<'static, super::Drv>);
// SAFETY: moved once to the same NS executor as the receiver and USB control task.
unsafe impl Send for SendSender {}

static RX: UartQueue = UartQueue::new();
static TX: UartQueue = UartQueue::new();

pub fn build(
    builder: &mut embassy_usb::Builder<'static, super::Drv>,
) -> CdcAcmClass<'static, super::Drv> {
    static STATE: StaticCell<State> = StaticCell::new();
    super::usb::allocate_for(super::usb::Transport::Studio);
    CdcAcmClass::new(builder, STATE.init(State::new()), 64)
}
pub fn spawn(class: CdcAcmClass<'static, super::Drv>, spawner: embassy_executor::SendSpawner) {
    let (sender, receiver) = class.split();
    #[expect(
        clippy::unwrap_used,
        reason = "each static transport task is spawned once"
    )]
    {
        spawner.spawn(receive(SendReceiver(receiver)).unwrap());
        spawner.spawn(transmit(SendSender(sender)).unwrap());
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn rsk_studio_read() -> i32 {
    critical_section::with(|_| RX.pop().map_or(-1, i32::from))
}
#[unsafe(no_mangle)]
pub extern "C" fn rsk_studio_write(byte: u8) -> i32 {
    critical_section::with(|_| if TX.push(byte) { 0 } else { -11 })
}

#[embassy_executor::task]
async fn receive(receiver: SendReceiver) {
    let mut receiver = receiver.0;
    loop {
        receiver.wait_connection().await;
        let mut packet = [0; 64];
        while let Ok(length) = receiver.read_packet(&mut packet).await {
            if let Some(bytes) = packet.get(..length) {
                for byte in bytes {
                    while !RX.push(*byte) {
                        embassy_time::Timer::after_millis(1).await;
                    }
                }
            }
        }
        while RX.pop().is_some() {}
    }
}
#[embassy_executor::task]
async fn transmit(sender: SendSender) {
    let mut sender = sender.0;
    loop {
        sender.wait_connection().await;
        let mut bytes = [0; 64];
        let mut count = 0;
        for target in &mut bytes {
            let Some(byte) = TX.pop() else {
                break;
            };
            *target = byte;
            count += 1;
        }
        if count != 0 {
            super::usb::bind_response_epoch(super::usb::Transport::Studio, super::session::epoch());
            if let Some(packet) = bytes.get(..count) {
                let _ = sender.write_packet(packet).await;
            }
        } else {
            embassy_time::Timer::after_millis(1).await;
        }
    }
}
