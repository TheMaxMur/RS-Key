/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (C) 2026 RS-Key contributors */

#include <errno.h>
#include "rsk_abi.h"
#include <zephyr/init.h>
#include <zephyr/irq.h>
#include <zephyr/kernel.h>
#include <zmk/usb.h>
#include <zmk/usb_hid.h>
#include <zmk/hid.h>
#include <zmk/event_manager.h>
#include <zmk/events/usb_conn_state_changed.h>
#include <zmk/hid_indicators.h>

extern void rsk_ns_init(void);
extern void SWI_IRQ_1(void);
extern void SWI_IRQ_4(void);
extern void TIMER1_IRQ_0(void);
extern uint32_t rsk_zmk_protocol(void);
extern void rsk_zmk_set_protocol(uint32_t);
extern uint32_t rsk_zmk_status(void);
extern uint32_t rsk_zmk_leds(void);
extern int rsk_zmk_send(const uint8_t *, size_t);

const uint8_t *rsk_zmk_descriptor(size_t *length) {
    *length = sizeof(zmk_hid_report_desc);
    return zmk_hid_report_desc;
}

static void executor_irq(const void *unused) { SWI_IRQ_1(); }
static void timer_irq(const void *unused) { TIMER1_IRQ_0(); }
static void notification_irq(const void *unused) { SWI_IRQ_4(); }

BUILD_ASSERT(ZMK_HID_REPORT_ID_KEYBOARD == RSK_BOARD_KEYBOARD_REPORT_ID);
BUILD_ASSERT(ZMK_HID_REPORT_ID_CONSUMER == RSK_BOARD_CONSUMER_REPORT_ID);
BUILD_ASSERT(ZMK_HID_REPORT_ID_MOUSE == RSK_BOARD_MOUSE_REPORT_ID);
BUILD_ASSERT(sizeof(struct zmk_hid_consumer_report) == RSK_BOARD_CONSUMER_REPORT_BYTES);
BUILD_ASSERT(sizeof(struct zmk_hid_mouse_report) == RSK_BOARD_MOUSE_REPORT_BYTES);
BUILD_ASSERT(sizeof(struct zmk_hid_keyboard_report) == RSK_BOARD_KEYBOARD_REPORT_BYTES, "RS-Key profile requires HKRO with six key slots");

static int transport_init(void) {
    IRQ_CONNECT(48, 2, executor_irq, NULL, 0);
    IRQ_CONNECT(51, 2, notification_irq, NULL, 0);
    IRQ_CONNECT(4, 2, timer_irq, NULL, 0);
    rsk_ns_init();
    return 0;
}
SYS_INIT(transport_init, POST_KERNEL, 80);

enum usb_dc_status_code zmk_usb_get_status(void) {
    switch (rsk_zmk_status()) {
    case 0: return USB_DC_DISCONNECTED;
    case 1: return USB_DC_RESET;
    case 2: return USB_DC_CONFIGURED;
    case 3: return USB_DC_SUSPEND;
    default: return USB_DC_ERROR;
    }
}
enum zmk_usb_conn_state zmk_usb_get_conn_state(void) {
    uint32_t status = rsk_zmk_status();
    return status >= 2 ? ZMK_USB_CONN_HID : status == 1 ? ZMK_USB_CONN_POWERED : ZMK_USB_CONN_NONE;
}
bool zmk_usb_is_hid_ready(void) { return rsk_zmk_status() == 2; }
void zmk_usb_hid_set_protocol(uint8_t protocol) { rsk_zmk_set_protocol(protocol); }

static int send_report(const uint8_t *bytes, size_t length) {
    if (!zmk_usb_is_hid_ready()) { return -ENODEV; }
    int64_t deadline = k_uptime_get() + 30;
    int result;
    do {
        result = rsk_zmk_send(bytes, length);
        if (result != -EAGAIN || k_is_in_isr() || k_uptime_get() >= deadline) { return result; }
        k_sleep(K_MSEC(1));
    } while (true);
}
int zmk_usb_hid_send_keyboard_report(void) {
    if (rsk_zmk_protocol() == HID_PROTOCOL_BOOT) {
        zmk_hid_boot_report_t *report = zmk_hid_get_boot_report();
        return send_report((const uint8_t *)report, sizeof(*report));
    }
    struct zmk_hid_keyboard_report *report = zmk_hid_get_keyboard_report();
    return send_report((const uint8_t *)report, sizeof(*report));
}
int zmk_usb_hid_send_consumer_report(void) {
    if (rsk_zmk_protocol() == HID_PROTOCOL_BOOT) { return -ENOTSUP; }
    struct zmk_hid_consumer_report *report = zmk_hid_get_consumer_report();
    return send_report((const uint8_t *)report, sizeof(*report));
}
#if IS_ENABLED(CONFIG_ZMK_POINTING)
int zmk_usb_hid_send_mouse_report(void) {
    if (rsk_zmk_protocol() == HID_PROTOCOL_BOOT) { return -ENOTSUP; }
    struct zmk_hid_mouse_report *report = zmk_hid_get_mouse_report();
    return send_report((const uint8_t *)report, sizeof(*report));
}
#endif

static void status_work(struct k_work *work);
K_WORK_DELAYABLE_DEFINE(status_notifier, status_work);
static void status_work(struct k_work *work) {
    static uint32_t previous_protocol = UINT32_MAX;
    uint32_t protocol = rsk_zmk_protocol();
    if (previous_protocol != protocol && zmk_usb_is_hid_ready()) {
        previous_protocol = protocol;
        zmk_usb_hid_send_keyboard_report();
    }
    static uint32_t previous = UINT32_MAX;
    uint32_t current = rsk_zmk_status();
    if (current != previous) {
        previous = current;
        raise_zmk_usb_conn_state_changed((struct zmk_usb_conn_state_changed){.conn_state = zmk_usb_get_conn_state()});
    }
#if IS_ENABLED(CONFIG_ZMK_HID_INDICATORS)
    static uint32_t previous_leds = UINT32_MAX;
    uint32_t leds = rsk_zmk_leds();
    if (previous_leds != leds) {
        previous_leds = leds;
        struct zmk_hid_led_report_body report = {.leds = leds};
        zmk_hid_indicators_process_report(&report, (struct zmk_endpoint_instance){.transport = ZMK_TRANSPORT_USB});
    }
#endif
    k_work_reschedule(&status_notifier, K_MSEC(1));
}
static int status_init(void) { k_work_reschedule(&status_notifier, K_MSEC(1)); return 0; }
SYS_INIT(status_init, APPLICATION, 90);
