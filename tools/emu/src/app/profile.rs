// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

mod cache;
use super::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;

pub(super) const DISPLAY: &str = "waveshare-rp2350-touch-lcd-2.8";
pub const ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/RSK_EMU_ELF"));
pub const SCREEN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/RSK_EMU_DISPLAY_ELF"));
pub const ROM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/RSK_EMU_ROM"));

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    board: Option<String>,
    features: Option<Vec<String>>,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    chip_id: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    version: u32,
    #[serde(default)]
    build: Selection,
    #[serde(default)]
    identity: Identity,
    #[serde(default)]
    usb: Usb,
    device: Option<Value>,
    fido: Option<Value>,
    piv: Option<Value>,
    openpgp: Option<Value>,
    oath: Option<Value>,
    presence: Option<Presence>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Presence {
    timeout: u8,
}

#[derive(Default, Deserialize, serde::Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Usb {
    vidpid: Option<String>,
    pub vid: Option<u16>,
    pub pid: Option<u16>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
    pub interfaces: Option<Vec<String>>,
}
impl Usb {
    pub fn ids(&self) -> (u16, u16) {
        if self.vidpid.as_deref() == Some("Yubikey5") {
            (0x1050, 0x0407)
        } else {
            (self.vid.unwrap_or(0x1209), self.pid.unwrap_or(0xf1d2))
        }
    }
    pub fn has(&self, s: &str) -> bool {
        self.interfaces
            .as_ref()
            .is_none_or(|v| v.iter().any(|a| a == s))
    }
    fn phy(&self, presence: Option<Presence>) -> Result<rsk_phy::PhyData> {
        use rsk_phy::{USB_ITF_CCID, USB_ITF_HID, USB_ITF_KB};
        let mask = self.interfaces.as_ref().map(|_| {
            (u8::from(self.has("ccid")) * USB_ITF_CCID)
                | (u8::from(self.has("fido")) * USB_ITF_HID)
                | (u8::from(self.has("otp")) * USB_ITF_KB)
        });
        let name = |s: &String| rsk_phy::Product::new(s.as_bytes()).context("invalid USB string");
        let timeout = presence.map(|p| p.timeout);
        ensure!(
            timeout.is_none_or(|t| t >= rsk_device::presence::MIN_TIMEOUT_SECS),
            "presence.timeout must be 10 to 255 seconds"
        );
        Ok(rsk_phy::PhyData {
            vid_pid: (self.vidpid.is_some() || self.vid.is_some()).then(|| self.ids()),
            usb_product: self.product.as_ref().map(name).transpose()?,
            usb_manufacturer: self.manufacturer.as_ref().map(name).transpose()?,
            enabled_usb_itf: mask,
            presence_timeout: timeout,
            ..Default::default()
        })
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.vidpid.as_deref(), None | Some("RSKey" | "Yubikey5")),
            "unknown usb.vidpid"
        );
        ensure!(
            self.vid.is_some() == self.pid.is_some()
                && !(self.vid.is_some() && self.vidpid.is_some()),
            "use usb.vidpid or both usb.vid and usb.pid"
        );
        ensure!(
            self.ids().0 != 0 && self.ids().1 != 0,
            "invalid USB identity"
        );
        for text in [&self.serial, &self.product, &self.manufacturer]
            .into_iter()
            .flatten()
        {
            ensure!(
                !text.is_empty()
                    && text.len() <= 31
                    && text.encode_utf16().count() <= rsk_phy::USB_STR_MAX
                    && !text.chars().any(char::is_control),
                "invalid USB string"
            );
        }
        if let Some(list) = &self.interfaces {
            ensure!(
                (self.has("fido") || self.has("ccid"))
                    && list
                        .iter()
                        .enumerate()
                        .all(|(i, k)| matches!(k.as_str(), "fido" | "ccid" | "otp")
                            && !list[..i].contains(k)),
                "invalid USB interfaces"
            );
        }
        Ok(())
    }
}

pub struct Build {
    pub executable: PathBuf,
    pub metadata: Value,
    pub usb: Usb,
    pub identity: Option<String>,
    pub display: bool,
    pub settings: Value,
    pub phy: rsk_phy::PhyData,
    pub image: Option<PathBuf>,
    _temp: Option<tempfile::NamedTempFile>,
}
pub fn digest(path: impl AsRef<Path>) -> Result<String> {
    let mut sha = Sha256::new();
    std::io::copy(&mut fs::File::open(path)?, &mut sha)?;
    Ok(format!("{:x}", sha.finalize()))
}

fn parse<T: serde::de::DeserializeOwned>(s: &str) -> Result<T> {
    toml::from_str(s).map_err(|_| anyhow::anyhow!("invalid profile TOML, field or type"))
}
pub(super) fn document(text: &str) -> Result<Value> {
    let p: Profile = parse(text)?;
    ensure!(p.version == 1, "unsupported profile version");
    let data: Value = parse(text)?;
    for app in ["device", "fido", "piv", "openpgp", "oath"] {
        ensure!(
            data.get(app).is_none_or(Value::is_object),
            "invalid {app} fields"
        );
    }
    Ok(data)
}
fn settings(p: &mut Profile, source: Option<&Path>) -> Result<Value> {
    let secrets: Value = if let Some(path) = source {
        store::secret_file(path).context("cannot read --secrets file")?;
        parse(&fs::read_to_string(path)?)?
    } else {
        json!({})
    };
    let mut out = json!({});
    for (app, fields, table) in [
        (
            "fido",
            &["pin", "always_uv", "min_pin_length"][..],
            p.fido.take(),
        ),
        ("piv", &["pin", "puk"], p.piv.take()),
        ("device", &["pin"], p.device.take()),
        ("openpgp", &["user_pin", "admin_pin"], p.openpgp.take()),
        ("oath", &["password"], p.oath.take()),
    ] {
        let Some(table) = table else { continue };
        for (field, v) in table.as_object().context("expected profile table")? {
            ensure!(fields.contains(&field.as_str()), "unknown field in {app}");
            let key = format!("{app}.{field}");
            let value = match field.as_str() {
                "always_uv" => {
                    ensure!(v.is_boolean(), "{key} must be a boolean");
                    v
                }
                "min_pin_length" => {
                    ensure!(
                        v.as_u64().is_some_and(|n| (4..=63).contains(&n)),
                        "invalid {key}"
                    );
                    v
                }
                _ => {
                    let value = if let Some(obj) = v.as_object() {
                        ensure!(obj.len() == 1, "invalid reference in {key}");
                        &secrets[v["secret"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .with_context(|| format!("invalid reference in {key}"))?]
                    } else {
                        v
                    };
                    ensure!(
                        value
                            .as_str()
                            .is_some_and(|s| !s.is_empty() && s.len() <= 127 && !s.contains('\0')),
                        "missing or invalid {key}"
                    );
                    value
                }
            };
            out[app][field] = value.clone();
        }
    }
    ensure!(
        out.get("fido").is_none() || out["fido"]["pin"].is_string(),
        "FIDO settings require fido.pin"
    );
    Ok(out)
}

pub(super) fn resolve(args: &NewKey) -> Result<Build> {
    resolve_build(args, None)
}
pub(super) fn resolve_build(args: &NewKey, source: Option<&Path>) -> Result<Build> {
    let txt = match &args.profile {
        Some(path) => fs::read_to_string(path).context("read key profile")?,
        None => "version = 1".into(),
    };
    let mut p: Profile = parse(&txt)?;
    ensure!(p.version == 1, "unsupported profile version");
    let settings = settings(&mut p, args.secrets.as_deref())?;
    if let Some(src) = args.restore.as_ref().or(args.store.as_ref())
        && src.join(".rs-key-lab").is_file()
    {
        let meta = [".build.json", "manifest.json"]
            .map(|f| src.join(f))
            .into_iter()
            .find(|f| f.is_file());
        if let Some(path) = meta {
            let info = store::read(&path)?;
            ensure!(
                args.profile.is_none(),
                "cannot apply a profile over a store"
            );
            p.build.board = info["board"].as_str().map(str::to_owned);
            p.build.features = Some(serde_json::from_value(info["features"].clone())?);
            if let Some(usb) = info.get("usb") {
                p.usb = serde_json::from_value(usb.clone())?;
            }
            p.identity.chip_id = info["identity"].as_str().map(str::to_owned);
        }
    }
    let board = p
        .build
        .board
        .as_deref()
        .unwrap_or(if args.board.as_deref() == Some("display") {
            DISPLAY
        } else {
            "default"
        });
    ensure!(
        matches!(
            board,
            "default" | DISPLAY | "waveshare-rp2350-touch-lcd-2.8-v2"
        ),
        "unknown board"
    );
    let display = board != "default";
    ensure!(
        board == "default" || board == DISPLAY || args.backend == Backend::Picoem,
        "this board needs a matching picoem firmware ELF"
    );
    ensure!(
        args.board
            .as_ref()
            .is_none_or(|s| (s == "display") == display),
        "stored board differs"
    );
    ensure!(
        !display || !args.auto && !args.free_button,
        "display requires panel input"
    );
    ensure!(
        display || settings.get("device").is_none(),
        "device.pin requires display"
    );
    if let Some(id) = &p.identity.chip_id {
        ensure!(
            id.len() == 16 && id.bytes().all(|c| c.is_ascii_hexdigit()),
            "expected 16 hex digits for identity.chip_id"
        );
    }
    p.usb.validate()?;
    ensure!(
        p.usb.has("fido") || settings.get("fido").is_none(),
        "FIDO provisioning needs FIDO HID"
    );
    ensure!(
        p.usb.has("ccid")
            || ["piv", "openpgp", "oath"]
                .iter()
                .all(|k| settings.get(k).is_none()),
        "card provisioning needs CCID"
    );
    let phy = if args.profile.is_some() {
        p.usb.phy(p.presence)?
    } else {
        rsk_phy::PhyData::default()
    };
    ensure!(
        !args.wait_pcsc || p.usb.has("ccid"),
        "--wait-pcsc needs CCID"
    );
    ensure!(
        args.features.is_none() || p.build.features.is_none(),
        "choose one feature source"
    );
    let mut features: Vec<String> = args
        .features
        .as_deref()
        .map(|s| s.split(',').map(str::to_owned).collect())
        .or(p.build.features)
        .unwrap_or_default();
    features.sort();
    features.dedup();
    let mut executable = std::env::current_exe()?;
    let mut tmp = None;
    let image = match args.backend {
        Backend::Native => {
            ensure!(args.image.is_none(), "--image requires picoem");
            let compiled = compiled_features();
            if features.is_empty() {
                features = compiled;
            } else if cache::effective(&features)? != cache::effective(&compiled)? {
                executable = cache::artifact(args, board, &features, source)?;
            }
            None
        }
        Backend::Picoem => {
            cache::effective(&features)?;
            ensure!(
                features.is_empty() || args.image.is_none(),
                "cannot attest features of a supplied ELF"
            );
            ensure!(
                p.usb.serial.is_none(),
                "picoem uses the firmware USB serial, usb.serial requires native"
            );
            ensure!(
                args.image.is_none() || p.usb == Usb::default(),
                "custom ELF must use default USB identity"
            );
            let path = if let Some(path) = &args.image {
                path.canonicalize()?
            } else if !features.is_empty() || (display && board != DISPLAY) {
                cache::artifact(args, board, &features, source)?
            } else {
                let bytes = if display { SCREEN } else { ELF };
                ensure!(
                    !bytes.is_empty(),
                    "no bundled firmware, use --image <combined.elf>"
                );
                let file = tempfile::NamedTempFile::new()?;
                fs::write(file.path(), bytes)?;
                let path = file.path().to_owned();
                tmp = Some(file);
                path
            };
            Some(path)
        }
    };
    let hash = digest(image.as_ref().unwrap_or(&executable))?;
    let enabled = cache::effective(&features)?;
    let metadata = json!({"version":env!("CARGO_PKG_VERSION"),"backend":args.backend.name(),"sha256":hash,
        "board":board,"features":features,"enabled":enabled,"vid":p.usb.ids().0,"pid":p.usb.ids().1,
        "interfaces":(["fido","ccid","otp"].into_iter().filter(|s|p.usb.has(s)).collect::<Vec<_>>()),
        "auto_touch_ms":if args.auto {args.auto_touch_ms} else {0},
        "presence":if display {"panel"} else if args.auto {"auto"} else if args.free_button {"button"} else {"manual"}});
    Ok(Build {
        executable,
        metadata,
        display,
        settings,
        phy,
        image,
        _temp: tmp,
        usb: p.usb,
        identity: p.identity.chip_id,
    })
}
fn compiled_features() -> Vec<String> {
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
        "preview-sign",
        "strict-config",
        "strict-up",
        "strong-pin"
    )
}
