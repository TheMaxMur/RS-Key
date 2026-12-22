// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use std::sync::LazyLock;

fn description(name: &str) -> (&'static str, &'static str) {
    match name {
        "always-uv" => ("Verification", "Require user verification by default"),
        "strong-pin" => ("Verification", "Apply stronger PIN rules"),
        "pinplus" => ("Verification", "Enable PIN+ support"),
        "strict-up" => ("Verification", "Apply strict presence checks"),
        "strict-config" => ("Verification", "Require confirmation for configuration"),
        "fips-profile" => ("Verification", "Select the FIPS policy profile"),
        "advertise-pqc" => ("Algorithms", "Advertise post-quantum algorithms"),
        "composite-pqc" => ("Algorithms", "Enable composite signatures"),
        "preview-sign" => ("Algorithms", "Enable preview signing"),
        "largeblob-ext" => ("Extensions", "CTAP 2.3 largeBlob extension"),
        "ea-conformance-rpid" => ("Conformance", "Enterprise attestation test RP"),
        "fido-conformance" => ("Conformance", "FIDO test configuration"),
        _ => ("Other", "Device build option"),
    }
}
static FEATURES: LazyLock<Vec<String>> = LazyLock::new(|| {
    let manifest: toml::Table =
        toml::from_str(include_str!("../../../Cargo.toml")).unwrap_or_default();
    let mut list = manifest
        .get("features")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(|t| t.keys())
        .filter(|f| profile::cache::effective(std::slice::from_ref(*f)).is_ok())
        .cloned()
        .collect::<Vec<_>>();
    list.sort_by_key(|s| description(s).0);
    list
});
pub fn picker(ui: &mut Ui, selection: &mut String, expanded: bool) -> bool {
    let mut explicit: Vec<String> = selection
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let mut changed = false;
    let summary = if explicit.is_empty() {
        "Default firmware".to_owned()
    } else {
        format!("{} selected · {}", explicit.len(), selection)
    };
    egui::CollapsingHeader::new(format!("Cargo features   ·   {summary}"))
        .id_salt("build_options")
        .default_open(expanded)
        .show(ui, |ui| {
            if ui.button("Reset to defaults").clicked() {
                explicit.clear();
                changed = true;
            }
            ui.label("Changes apply to new builds. Dependencies are selected automatically.");
            let deps = profile::cache::effective(&explicit).unwrap_or_default();
            let mut section = "";
            for name in FEATURES.iter() {
                let (group, help) = description(name);
                if group != section {
                    section = group;
                    ui.add_space(6.);
                    ui.strong(group);
                }
                let mut active = explicit.contains(name);
                let implied = !active && deps.contains(name);
                active |= implied;
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            !implied,
                            egui::Checkbox::new(&mut active, egui::RichText::new(name).monospace()),
                        )
                        .changed()
                    {
                        if active {
                            explicit.push(name.clone())
                        } else {
                            explicit.retain(|v| v != name)
                        }
                        changed = true;
                    }
                    ui.weak(if implied {
                        "Required by another selection"
                    } else {
                        help
                    });
                });
            }
        });
    if changed {
        explicit.sort();
        *selection = explicit.join(",");
    }
    changed
}
