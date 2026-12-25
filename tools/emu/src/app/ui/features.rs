// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use profile::cache::{self, Features};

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
        "pqc-attestation" => ("Algorithms", "Provision ML-DSA-44 enterprise attestation"),
        "pqc-long-attestation" => ("Algorithms", "Experimental long EA replies (custom client)"),
        "pqc-self-attestation" => (
            "Algorithms",
            "Allow self-attestation for both ML-DSA-87 variants",
        ),
        "preview-sign" => ("Algorithms", "Enable preview signing"),
        "largeblob-ext" => ("Extensions", "CTAP 2.3 largeBlob extension"),
        "ea-conformance-rpid" => ("Conformance", "Enterprise attestation test RP"),
        "fido-conformance" => ("Conformance", "FIDO test configuration"),
        _ => ("Other", "Device build option"),
    }
}
pub fn picker(ui: &mut Ui, selection: &mut String, expanded: bool, map: Option<&Features>) -> bool {
    let Some(map) = map else {
        ui.weak("Check prerequisites or load the revision's sources to list available features.");
        return ui
            .add(
                editor::input(selection, ui.available_width())
                    .hint_text("Feature names, comma separated"),
            )
            .changed();
    };
    let mut names: Vec<_> = map.keys().collect();
    names.sort_by_key(|s| description(s).0);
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
            let deps = cache::expand(map, &explicit).unwrap_or_default();
            if explicit.iter().any(|flag| !map.contains_key(flag)) {
                ui.colored_label(
                    AMBER,
                    "Selection contains unavailable features. Reset or change sources.",
                );
            }
            let mut section = "";
            for name in names {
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
