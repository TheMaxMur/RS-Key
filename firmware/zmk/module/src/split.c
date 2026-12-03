/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (C) 2026 RS-Key contributors */

#include <zephyr/init.h>
#include <zephyr/kernel.h>
#include <zmk/event_manager.h>
#include <zmk/events/position_state_changed.h>
#include "rsk_abi.h"

#if IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL)
extern bool rsk_zmk_remote_event(uint32_t, uint32_t, uint64_t);
extern uint64_t rsk_zmk_remote_releases(uint64_t);

bool rsk_split_position_event(uint8_t source, uint32_t position, bool pressed) {
    return source == 0 && rsk_zmk_remote_event(position, pressed, k_uptime_get());
}
static void reconcile(struct k_work *work) {
    uint64_t releases = rsk_zmk_remote_releases(k_uptime_get());
    for (uint32_t key = 0; key < 36; key++) {
        if (releases & BIT64(key)) {
            raise_zmk_position_state_changed((struct zmk_position_state_changed){
                .source = 0, .position = key, .state = false, .timestamp = k_uptime_get()});
        }
    }
}
#else
#include <zmk/split/peripheral.h>
static uint64_t keys;
static int observe(const zmk_event_t *event) {
    struct zmk_position_state_changed *position = as_zmk_position_state_changed(event);
    if (position && position->position < 36 && (RSK_BOARD_RIGHT_MASK & BIT64(position->position))) {
        if (position->state) { keys |= BIT64(position->position); }
        else { keys &= ~BIT64(position->position); }
    }
    return ZMK_EV_EVENT_BUBBLE;
}
ZMK_LISTENER(rskey_resync, observe);
ZMK_SUBSCRIPTION(rskey_resync, zmk_position_state_changed);
static void reconcile(struct k_work *work) {
    static uint32_t key;
    do { key = (key + 1) % 36; } while (!(RSK_BOARD_RIGHT_MASK & BIT64(key)));
    {
        struct zmk_split_transport_peripheral_event event = {
            .type = ZMK_SPLIT_TRANSPORT_PERIPHERAL_EVENT_TYPE_KEY_POSITION_EVENT,
            .data.key_position_event = {.position = key, .pressed = (keys & BIT64(key)) != 0}};
        zmk_split_peripheral_report_event(&event);
    }
}
#endif

static void reconcile_work(struct k_work *work);
K_WORK_DELAYABLE_DEFINE(reconciliation, reconcile_work);
static void reconcile_work(struct k_work *work) {
    reconcile(work);
    k_work_reschedule(&reconciliation, K_MSEC(IS_ENABLED(CONFIG_ZMK_SPLIT_ROLE_CENTRAL) ? 1 : RSK_BOARD_RESYNC_KEY_MS));
}
static int split_init(void) { k_work_reschedule(&reconciliation, K_MSEC(RSK_BOARD_RESYNC_MS)); return 0; }
SYS_INIT(split_init, APPLICATION, 90);
