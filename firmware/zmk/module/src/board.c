/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (C) 2026 RS-Key contributors */

#include <errno.h>
#include <string.h>
#include <zephyr/device.h>
#include <zephyr/drivers/flash.h>
#include <zephyr/drivers/kscan.h>
#include <zephyr/drivers/uart.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/byteorder.h>

#include "rsk_abi.h"
#define PENDING RSK_PENDING
#define SETTINGS_BYTES RSK_BOARD_SETTINGS_BYTES
#define SECTOR_BYTES RSK_BOARD_FLASH_SECTOR
#define PAGE_BYTES RSK_BOARD_FLASH_PAGE
extern uint32_t rsk_tz_board(uint32_t, uint32_t, uint8_t *, uint32_t);
extern uint32_t rsk_tz_usb(uint32_t, uint32_t, uint8_t *, uint32_t);
extern int rsk_studio_read(void);
extern int rsk_studio_write(uint8_t);

static int poll_in(const struct device *dev, unsigned char *byte) {
    int port = (uintptr_t)dev->config;
    if (port == 1) {
        int result = rsk_studio_read();
        if (result < 0) { return -1; }
        *byte = result;
    } else {
        uint32_t result = rsk_tz_board(RSK_BOARD_UART_READ, 0, NULL, 0);
        if (result > UINT8_MAX) { return -1; }
        *byte = result;
    }
    return 0;
}
static void poll_out(const struct device *dev, unsigned char byte) {
    int port = (uintptr_t)dev->config;
    while (port == 1 ? rsk_studio_write(byte) == -EAGAIN : rsk_tz_board(RSK_BOARD_UART_WRITE, byte, NULL, 0) == PENDING) {
        k_sleep(K_MSEC(1));
    }
}
static const struct uart_driver_api uart_api = {.poll_in = poll_in, .poll_out = poll_out};
#define UART_DEFINE(i) DEVICE_DT_INST_DEFINE(i, NULL, NULL, NULL, (void *)(uintptr_t)DT_INST_PROP(i, port), PRE_KERNEL_1, 50, &uart_api);
#define DT_DRV_COMPAT rskey_uart
DT_INST_FOREACH_STATUS_OKAY(UART_DEFINE)
#undef DT_DRV_COMPAT

struct scan_data { kscan_callback_t callback; bool enabled; uint32_t previous; struct k_work_delayable work; };
static void scan_work(struct k_work *work) {
    struct scan_data *data = CONTAINER_OF(k_work_delayable_from_work(work), struct scan_data, work);
    if (!data->enabled) { return; }
    const struct device *dev = DEVICE_DT_GET(DT_NODELABEL(board_kscan));
    uint8_t bytes[8] = {0};
    uint32_t epoch = rsk_tz_usb(RSK_USB_EPOCH, 0, NULL, 0);
    uint32_t result = rsk_tz_usb(RSK_USB_KEYBOARD_STATE, epoch, bytes, sizeof(bytes));
    uint32_t keys = result == 8 && !(bytes[7] & 0x80) ? sys_get_le32(bytes) : 0;
    static const uint8_t raw_positions[18] = {1,2,3,4,5,7,8,9,10,11,13,14,15,16,17,18,19,20};
    uint32_t changes = keys ^ data->previous;
    data->previous = keys;
    for (size_t i = 0; i < ARRAY_SIZE(raw_positions); i++) {
        if ((changes & BIT(i)) && data->callback) { data->callback(dev, 0, raw_positions[i], (keys & BIT(i)) != 0); }
    }
    k_work_reschedule(&data->work, K_MSEC(1));
}
static int scan_config(const struct device *dev, kscan_callback_t callback) { ((struct scan_data *)dev->data)->callback = callback; return 0; }
static int scan_enable(const struct device *dev) {
    struct scan_data *data = dev->data;
    data->enabled = true;
    k_work_reschedule(&data->work, K_NO_WAIT);
    return 0;
}
static int scan_disable(const struct device *dev) {
    struct scan_data *data = dev->data;
    data->enabled = false;
    k_work_cancel_delayable(&data->work);
    return 0;
}
static int scan_init(const struct device *dev) { k_work_init_delayable(&((struct scan_data *)dev->data)->work, scan_work); return 0; }
static struct scan_data scan_state;
static const struct kscan_driver_api scan_api = {.config = scan_config, .enable_callback = scan_enable, .disable_callback = scan_disable};
DEVICE_DT_DEFINE(DT_NODELABEL(board_kscan), scan_init, NULL, &scan_state, NULL, POST_KERNEL, 50, &scan_api);

static int flash_transfer(uint32_t operation, off_t offset, void *bytes, size_t length) {
    if (offset < 0 || (uint64_t)offset + length > SETTINGS_BYTES) { return -EINVAL; }
    while (length) {
        size_t count = MIN(length, PAGE_BYTES);
        uint32_t result = rsk_tz_board(operation, offset, bytes, count);
        if (result == PENDING) { k_sleep(K_MSEC(1)); continue; }
        if (result != count) { return -EIO; }
        bytes = (uint8_t *)bytes + count;
        offset += count;
        length -= count;
    }
    return 0;
}
static int flash_read_proxy(const struct device *dev, off_t offset, void *bytes, size_t length) { return flash_transfer(RSK_BOARD_FLASH_READ, offset, bytes, length); }
static int flash_write_proxy(const struct device *dev, off_t offset, const void *bytes, size_t length) {
    if (offset < 0 || (uint64_t)offset + length > SETTINGS_BYTES) { return -EINVAL; }
    uint8_t copy[PAGE_BYTES];
    while (length) {
        size_t count = MIN(length, sizeof(copy));
        memcpy(copy, bytes, count);
        int result = flash_transfer(RSK_BOARD_FLASH_WRITE, offset, copy, count);
        if (result) { return result; }
        bytes = (const uint8_t *)bytes + count;
        offset += count;
        length -= count;
    }
    return 0;
}
static int flash_erase_proxy(const struct device *dev, off_t offset, size_t length) {
    if (offset < 0 || offset % SECTOR_BYTES || length % SECTOR_BYTES || (uint64_t)offset + length > SETTINGS_BYTES) { return -EINVAL; }
    while (length) {
        uint32_t result = rsk_tz_board(RSK_BOARD_FLASH_ERASE, offset, NULL, 0);
        if (result == PENDING) { k_sleep(K_MSEC(1)); continue; }
        if (result != 0) { return -EIO; }
        offset += SECTOR_BYTES;
        length -= SECTOR_BYTES;
    }
    return 0;
}
static const struct flash_parameters parameters = {.write_block_size = 1, .erase_value = 0xff};
static const struct flash_parameters *get_parameters(const struct device *dev) { return &parameters; }
static int get_size(const struct device *dev, uint64_t *size) { *size = SETTINGS_BYTES; return 0; }
static void page_layout(const struct device *dev, const struct flash_pages_layout **layout, size_t *size) {
    static const struct flash_pages_layout pages = {.pages_count = SETTINGS_BYTES / SECTOR_BYTES, .pages_size = SECTOR_BYTES};
    *layout = &pages; *size = 1;
}
static const struct flash_driver_api flash_api = {
    .read = flash_read_proxy, .write = flash_write_proxy, .erase = flash_erase_proxy,
    .get_parameters = get_parameters, .get_size = get_size, .page_layout = page_layout,
};
DEVICE_DT_DEFINE(DT_NODELABEL(settings_flash), NULL, NULL, NULL, NULL, POST_KERNEL, 50, &flash_api);
