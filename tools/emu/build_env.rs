// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

pub const ARM_GCC: &str = "arm-none-eabi-gcc";

// The TrustZone gateway needs the C frontend. GCC --version succeeds even
// when a partial installation is missing cc1.
pub fn check_gateway(compiler: &std::path::Path) -> anyhow::Result<()> {
    let result = std::process::Command::new(compiler)
        .args([
            "-mcpu=cortex-m33",
            "-mthumb",
            "-mcmse",
            "-mfloat-abi=hard",
            "-mfpu=fpv5-sp-d16",
            "-x",
            "c",
            "-S",
            "-",
            "-o",
            "-",
        ])
        .output()?;
    anyhow::ensure!(
        result.status.success(),
        "install the complete {ARM_GCC} toolchain with cc1 and Cortex-M33 CMSE support"
    );
    Ok(())
}

// A parent Cargo process or a board build must not configure the new device.
pub fn reset(cmd: &mut std::process::Command) {
    for (name, _) in std::env::vars_os() {
        let key = name.to_string_lossy();
        if key.starts_with("CFBK_TZ_")
            || key.starts_with("PK_DISPLAY_")
            || key.starts_with("CARGO_PROFILE_")
            || key.starts_with("CARGO_TARGET_")
            || key.starts_with("RUSTC_")
            || matches!(
                key.as_ref(),
                "RUSTFLAGS"
                    | "CARGO_ENCODED_RUSTFLAGS"
                    | "BOARD"
                    | "FLASH_SIZE"
                    | "LED_KIND"
                    | "LED_PIN"
                    | "LED_ORDER"
                    | "LED_POWER_PIN"
                    | "MAX_LEDS"
                    | "USR_LED_PIN"
                    | "USR_LED_ACTIVE_HIGH"
                    | "WAKE_ACTIVE_HIGH"
                    | "XOSC_DELAY_MULT"
                    | "DISPLAY_TP_CHIP"
                    | "FAKE_DEVK"
                    | "FAKE_MKEK"
                    | "VIDPID"
                    | "USB_VID"
                    | "USB_PID"
                    | "USB_MANUFACTURER"
                    | "USB_PRODUCT"
                    | "FW_VERSION"
                    | "KVMAIN"
                    | "PRESENCE_PIN"
                    | "PRESENCE_ACTIVE_HIGH"
                    | "WAKE_PIN"
            )
        {
            cmd.env_remove(name);
        }
    }
    cmd.env_remove("CARGO_BUILD_TARGET")
        .env_remove("CARGO_BUILD_RUSTFLAGS");
}
