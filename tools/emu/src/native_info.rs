// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

pub fn compiled_features() -> Vec<String> {
    macro_rules! enabled{($($f:literal),*)=>{[$(($f,cfg!(feature=$f))),*].into_iter().filter(|x|x.1).map(|x|x.0.to_owned()).collect()}}
    enabled!(
        "advertise-pqc",
        "always-uv",
        "composite-pqc",
        "ea-conformance-rpid",
        "fido-conformance",
        "fips-profile",
        "largeblob-ext",
        "pinplus",
        "pqc-attestation",
        "pqc-long-attestation",
        "pqc-self-attestation",
        "preview-sign",
        "strict-config",
        "strict-up",
        "strong-pin"
    )
}

pub const PROTOCOL: u32 = 1;
pub fn identity() -> serde_json::Value {
    serde_json::json!({"protocol":PROTOCOL,"target":env!("CFBK_HOST"),
        "build_id":option_env!("CFBK_BUILD_ID").unwrap_or("builtin"),
        "revision":option_env!("CFBK_DEVICE_REVISION").unwrap_or("builtin"),
        "board":option_env!("CFBK_DEVICE_BOARD").unwrap_or("any"),
        "features":compiled_features(),"actions":["urb","reset","button","panel","factory"]})
}
