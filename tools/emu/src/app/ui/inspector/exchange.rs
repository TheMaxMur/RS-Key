// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
fn request_field(ui: &mut Ui, name: &str, value: &str) {
    if name.len() > 24 {
        ui.label(egui::RichText::new(name).font(small()).color(SUB));
        ui.add(egui::Label::new(egui::RichText::new(value.trim()).font(mono()).color(INK)).wrap());
        ui.add_space(4.);
        return;
    }
    ui.horizontal_top(|ui| {
        let (area, _) = ui.allocate_exact_size(vec2(144., 20.), egui::Sense::hover());
        label(ui, area, name, small(), SUB);
        ui.add(egui::Label::new(egui::RichText::new(value.trim()).font(mono()).color(INK)).wrap());
    });
}
fn request(ui: &mut Ui, v: &Value) {
    let operation = v["operation"].as_str().unwrap_or("USB request");
    if let Some(reason) = match operation {
        "MakeCredential" => Some("Register a new credential for this relying party."),
        "GetAssertion" => Some("Sign a challenge with an existing credential."),
        "GetInfo" => Some("Read the key’s capabilities and supported options."),
        "ClientPIN" => Some("Negotiate or use PIN verification. The payload is private."),
        "GetNextAssertion" => Some("Continue listing matching credentials."),
        "SELECT" => Some("Select a smart card application or file."),
        "VERIFY" => Some("Verify a reference value such as a card PIN."),
        "GET DATA" => Some("Read the requested data object from the card."),
        "GENERAL AUTHENTICATE" => {
            Some("Perform a cryptographic operation with the selected PIV key.")
        }
        "CALCULATE" => Some("Request a code for one OATH credential."),
        "CALCULATE ALL" => Some("Request codes for all available OATH credentials."),
        "Reset" => Some("Request a factory reset of the authenticator."),
        _ => None,
    } {
        ui.label(reason);
        ui.add_space(8.);
    }
    if let Some(algs) = v["algorithms"].as_array() {
        let names = algs
            .iter()
            .filter_map(Value::as_i64)
            .map(requests::algorithm)
            .collect::<Vec<_>>()
            .join(", ");
        request_field(ui, "Requested algorithms", &names);
    }
    for (field, name) in [
        ("rp_id", "Relying party"),
        ("header", "CLA INS P1 P2"),
        ("malformed", "Invalid APDU length"),
        ("aid", "Requested AID"),
        ("nc", "Command data bytes"),
        ("ne", "Response limit (bytes)"),
        (
            "slot",
            if v["applet"] == "OTP" {
                "OTP command"
            } else {
                "Key reference"
            },
        ),
        ("algorithm", "Algorithm ID"),
        ("object", "Data object"),
        ("format", "Code format"),
        ("channel", "Channel"),
        ("rk", "Discoverable credential"),
        ("up", "User presence"),
        ("uv", "User verification"),
        ("extensions", "Extensions"),
        (
            "credential_count",
            if operation == "MakeCredential" {
                "Excluded credentials"
            } else {
                "Allowed credentials"
            },
        ),
    ] {
        if field == "ne" && v[field] == 0 {
            request_field(ui, name, "Unspecified");
        } else if !v[field].is_null() {
            request_field(ui, name, &number(&v[field]));
        }
    }
    ui.add_space(6.);
}

pub(super) fn is_usb(v: &Value) -> bool {
    matches!(v["event"].as_str(), Some("usb-request" | "usb-response"))
}

fn bytes(n: u64) -> String {
    if n == 1 {
        "1 byte".into()
    } else {
        format!("{n} bytes")
    }
}

pub(super) struct Pair<'a> {
    pub request: Option<&'a Value>,
    replies: Vec<&'a Value>,
}
impl<'a> Pair<'a> {
    pub fn find(rows: &'a VecDeque<Value>, v: &'a Value) -> Self {
        if !is_usb(v) {
            return Self {
                request: None,
                replies: vec![],
            };
        }
        let seq = v["request_seq"].as_u64().or_else(|| v["seq"].as_u64());
        let direct = rows
            .iter()
            .find(|r| r["event"] == "usb-response" && r["request_seq"].as_u64() == seq);
        let root = direct.and_then(|r| r["origin_seq"].as_u64()).or(seq);
        let request = rows
            .iter()
            .find(|r| r["event"] == "usb-request" && r["seq"].as_u64() == root);
        let replies = rows
            .iter()
            .filter(|r| {
                r["event"] == "usb-response"
                    && (r["request_seq"].as_u64() == root || r["origin_seq"].as_u64() == root)
            })
            .collect();
        Self { request, replies }
    }
    pub fn summary(&self, v: &Value) -> String {
        let first = self.request.unwrap_or(v);
        let mut line = category(first).to_owned();
        if self.request.is_some() {
            line.push_str(&format!("   ·   USB OUT {}", number(&first["endpoint"])));
            if let Some(size) = first["length"].as_u64() {
                line.push_str(&format!("   ·   {}", bytes(size)));
            }
        }
        if let Some(last) = self.replies.last() {
            line.push_str(&format!("   ·   USB IN {}", number(&last["endpoint"])));
            if let Some(us) = last["elapsed_us"].as_u64()
                && self.replies.len() == 1
            {
                line.push_str(&format!("   ·   {}.{:03} ms", us / 1000, us % 1000));
            }
        }
        line
    }
    pub fn show(&self, ui: &mut Ui, v: &Value, rows: &VecDeque<Value>) {
        if let Some(q) = self.request {
            ui.strong(format!("Request #{}", number(&q["seq"])));
            ui.add_space(4.);
            request(ui, q);
            raw(ui, q, "Raw · hex", "raw");
        } else {
            ui.label(format!(
                "Request #{} is outside the available history.",
                number(v.get("origin_seq").unwrap_or(&v["request_seq"]))
            ));
        }
        if self.replies.is_empty() {
            ui.add_space(6.);
            ui.label("No response captured.");
            return;
        }
        for r in &self.replies {
            ui.add_space(8.);
            ui.separator();
            ui.add_space(8.);
            ui.push_id(r["seq"].as_u64(), |ui| {
                if r.get("origin_seq").is_some()
                    && let Some(part) = rows
                        .iter()
                        .find(|q| q["event"] == "usb-request" && q["seq"] == r["request_seq"])
                {
                    ui.collapsing(
                        format!(
                            "Request #{}  ·  {}",
                            number(&part["seq"]),
                            number(&part["operation"])
                        ),
                        |ui| {
                            request(ui, part);
                            raw(ui, part, "Raw · hex", "raw");
                        },
                    );
                }
                ui.strong(format!(
                    "Response #{}  →  request #{}   ·   {}",
                    number(&r["seq"]),
                    number(&r["request_seq"]),
                    bytes(r["length"].as_u64().unwrap_or_default())
                ));
                ui.add_space(4.);
                ui.monospace(format!(
                    "{}   {}",
                    number(&r["status_code"]),
                    number(&r["result"])
                ));
                ui.add_space(6.);
                raw(ui, r, "Response · hex", "raw");
                if r.get("assembled").is_some() {
                    raw(ui, r, "Assembled CTAP · hex", "assembled");
                }
                if let Some(map) = r["decoded"].as_object() {
                    ui.add_space(6.);
                    if map.contains_key("versions") {
                        get_info(ui, map);
                    } else {
                        for (name, value) in map {
                            request_field(ui, name, &number(value));
                        }
                    }
                }
            });
        }
    }
}

fn get_info(ui: &mut Ui, fields: &serde_json::Map<String, Value>) {
    let main = [
        "versions",
        "transports",
        "algorithms",
        "extensions",
        "aaguid",
        "options",
        "Assembled bytes",
    ];
    for field in main {
        if let Some(v) = fields.get(field) {
            if let Some(options) = v.as_object() {
                for state in [true, false] {
                    let names = options
                        .iter()
                        .filter(|(_, v)| v.as_bool() == Some(state))
                        .map(|(key, _)| key.as_str())
                        .collect::<Vec<_>>();
                    if !names.is_empty() {
                        request_field(
                            ui,
                            if state {
                                "Enabled options"
                            } else {
                                "Disabled options"
                            },
                            &names.join(", "),
                        );
                    }
                }
            } else {
                request_field(
                    ui,
                    match field {
                        "versions" => "Versions",
                        "extensions" => "Extensions",
                        "algorithms" => "Algorithms",
                        "transports" => "Transports",
                        "aaguid" => "AAGUID",
                        _ => field,
                    },
                    &number(v),
                );
            }
        }
    }
    if fields.keys().any(|name| !main.contains(&name.as_str())) {
        ui.add_space(4.);
        ui.collapsing("Limits, PIN policy and other capabilities", |ui| {
            for (name, value) in fields {
                if !main.contains(&name.as_str()) {
                    request_field(ui, name, &number(value));
                }
            }
        });
    }
}
fn raw(ui: &mut Ui, v: &Value, title: &str, key: &str) {
    let Some(raw) = v[key].as_str() else {
        ui.label("Raw bytes available in live sessions only.");
        return;
    };
    ui.collapsing(title, |ui| {
        if ui.button("Copy hex").clicked() {
            ui.ctx().copy_text(raw.into());
        }
        if v["masked"] == true {
            ui.label("** marks omitted sensitive or unsupported data.");
        }
        for line in raw.as_bytes().chunks(48) {
            ui.monospace(String::from_utf8_lossy(line));
        }
    });
}
