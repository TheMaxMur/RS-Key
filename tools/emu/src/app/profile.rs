// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

pub(super) mod cache;
mod compiler;
pub(super) mod doctor;
mod source;
use super::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) const DISPLAY: &str = "waveshare-rp2350-touch-lcd-2.8";
pub(super) const DISPLAY_V2: &str = "waveshare-rp2350-touch-lcd-2.8-v2";
pub const ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/CFBK_EMU_ELF"));
pub const SCREEN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/CFBK_EMU_DISPLAY_ELF"));
pub const ROM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/CFBK_EMU_ROM"));

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    revision: Option<String>,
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
    led: Option<Value>,
    otp: Option<Value>,
    management: Option<Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Presence {
    timeout: u8,
}

use crate::native_info::compiled_features;
pub use crate::usb_profile::Usb;
impl Usb {
    fn phy(&self, presence: Option<Presence>) -> Result<cfbk_phy::PhyData> {
        use cfbk_phy::{USB_ITF_CCID, USB_ITF_HID, USB_ITF_KB};
        let mask = self.interfaces.as_ref().map(|_| {
            (u8::from(self.has("ccid")) * USB_ITF_CCID)
                | (u8::from(self.has("fido")) * USB_ITF_HID)
                | (u8::from(self.has("otp")) * USB_ITF_KB)
        });
        let name = |s: &String| cfbk_phy::Product::new(s.as_bytes()).context("invalid USB string");
        let timeout = presence.map(|p| p.timeout);
        ensure!(
            timeout.is_none_or(|t| t >= cfbk_device::presence::MIN_TIMEOUT_SECS),
            "presence.timeout must be 10 to 255 seconds"
        );
        Ok(cfbk_phy::PhyData {
            vid_pid: (self.vidpid.is_some() || self.vid.is_some()).then(|| self.ids()),
            usb_product: self.product.as_ref().map(name).transpose()?,
            usb_manufacturer: self.manufacturer.as_ref().map(name).transpose()?,
            enabled_usb_itf: mask,
            presence_timeout: timeout,
            ..Default::default()
        })
    }
}
pub struct Build {
    pub executable: PathBuf,
    pub metadata: Value,
    pub usb: Usb,
    pub identity: Option<String>,
    pub display: bool,
    pub settings: Value,
    pub phy: cfbk_phy::PhyData,
    pub image: Option<PathBuf>,
    _temp: Option<tempfile::NamedTempFile>,
    _lease: Option<fs::File>,
}
pub fn digest(path: impl AsRef<Path>) -> Result<String> {
    let mut sha = Sha256::new();
    std::io::copy(&mut fs::File::open(path)?, &mut sha)?;
    Ok(format!("{:x}", sha.finalize()))
}

fn parse<T: serde::de::DeserializeOwned>(s: &str) -> Result<T> {
    toml::from_str(s).map_err(|_| anyhow::anyhow!("invalid profile TOML, field or type"))
}
fn validate_device(p: &Profile, settings: &Value) -> Result<()> {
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
            || ["piv", "openpgp", "oath", "led", "otp", "management"]
                .iter()
                .all(|k| settings.get(k).is_none()),
        "card provisioning needs CCID"
    );
    ensure!(
        p.usb.has("otp") || settings.get("otp").is_none(),
        "HOTP slots require OTP HID"
    );
    if let Some(enabled) = settings["management"]["enabled"].as_array() {
        for app in ["fido", "openpgp", "otp", "oath", "piv"] {
            ensure!(
                settings.get(app).is_none() || enabled.iter().any(|name| name == app),
                "management.enabled excludes configured {app}"
            );
        }
    }
    if let Some(board) = &p.build.board {
        ensure!(
            matches!(board.as_str(), "default" | DISPLAY | DISPLAY_V2),
            "unknown board"
        );
    }
    Ok(())
}
pub(super) fn document(text: &str) -> Result<Value> {
    let mut p: Profile = parse(text)?;
    ensure!(p.version == 1, "unsupported profile version");
    if let Some(rev) = &p.build.revision {
        source::validate(rev)?;
    }
    if p.build.revision.is_none()
        && let Some(features) = &p.build.features
    {
        cache::effective(features)?;
    }
    let configured = settings(&mut p, None, true)?;
    validate_device(&p, &configured)?;
    p.usb.phy(p.presence)?;
    let data: Value = parse(text)?;
    for app in [
        "device",
        "fido",
        "piv",
        "openpgp",
        "oath",
        "led",
        "otp",
        "management",
    ] {
        ensure!(
            data.get(app).is_none_or(Value::is_object),
            "invalid {app} fields"
        );
    }
    Ok(data)
}
pub(super) const APPLICATIONS: [(&str, u16); 6] = [
    ("fido", cfbk_devconf::CAP_FIDO2),
    ("u2f", cfbk_devconf::CAP_U2F),
    ("piv", cfbk_devconf::CAP_PIV),
    ("openpgp", cfbk_devconf::CAP_OPENPGP),
    ("otp", cfbk_devconf::CAP_OTP),
    ("oath", cfbk_devconf::CAP_OATH),
];

fn settings(p: &mut Profile, source: Option<&Path>, validate_only: bool) -> Result<Value> {
    let secrets: Value = if let Some(path) = source.filter(|_| !validate_only) {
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
        ("otp", &["slot1", "slot2"], p.otp.take()),
        ("led", &["brightness"], p.led.take()),
        ("management", &["enabled"], p.management.take()),
    ] {
        let Some(table) = table else { continue };
        for (field, v) in table.as_object().context("expected profile table")? {
            ensure!(fields.contains(&field.as_str()), "unknown field in {app}");
            let key = format!("{app}.{field}");
            let value = match field.as_str() {
                "brightness" => {
                    ensure!(
                        v.as_u64().is_some_and(|n| n <= 255),
                        "led.brightness must be 0 to 255"
                    );
                    v
                }
                "enabled" => {
                    let apps = v.as_array().context("management.enabled requires a list")?;
                    ensure!(
                        !apps.is_empty()
                            && apps.iter().all(|n| n
                                .as_str()
                                .is_some_and(|s| APPLICATIONS.iter().any(|(app, _)| *app == s))),
                        "invalid enabled applications"
                    );
                    v
                }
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
                        let name = v["secret"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .with_context(|| format!("invalid reference in {key}"))?;
                        if validate_only {
                            &v["secret"]
                        } else {
                            &secrets[name]
                        }
                    } else {
                        v
                    };
                    ensure!(
                        value
                            .as_str()
                            .is_some_and(|s| !s.is_empty() && s.len() <= 127 && !s.contains('\0')),
                        "missing or invalid {key}"
                    );
                    if app == "otp" && !(validate_only && v.is_object()) {
                        ensure!(
                            value.as_str().is_some_and(
                                |s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
                            ),
                            "HOTP requires 40 hexadecimal digits"
                        );
                    }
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
    resolve_build(args, false, None)
}
pub(super) fn read_profile(path: &Path) -> Result<String> {
    let path = if let Some(name) = path.to_str().and_then(|s| s.strip_prefix('@')) {
        super::library::commands::profile_path(name)?
    } else {
        path.to_owned()
    };
    fs::read_to_string(path).context("read key profile")
}
fn load(args: &NewKey) -> Result<Profile> {
    let txt = match &args.profile {
        Some(path) => read_profile(path)?,
        None => "version = 1".into(),
    };
    let mut p: Profile = parse(&txt)?;
    ensure!(p.version == 1, "unsupported profile version");
    if let Some(rev) = &args.revision {
        ensure!(
            p.build.revision.as_ref().is_none_or(|s| s == rev),
            "conflicting build.revision and --revision"
        );
        p.build.revision = Some(rev.clone());
    }
    if let Some(rev) = &p.build.revision {
        source::validate(rev)?;
    }
    Ok(p)
}
pub(super) fn build(
    args: &NewKey,
    local: Option<&Path>,
    stopping: &AtomicBool,
) -> Result<(Value, bool)> {
    let p = load(args)?;
    let rev = p.build.revision.as_deref();
    ensure!(
        args.image.is_none() || (local.is_none() && rev.is_none()),
        "cannot select sources for --image"
    );
    ensure!(
        args.image.is_none()
            || (args.features.is_none() && p.build.features.as_ref().is_none_or(Vec::is_empty)),
        "cannot attest features of a supplied ELF"
    );
    let from_source = args.build_id.is_none()
        && (local.is_some()
            || rev.is_some()
            || args.features.is_some()
            || p.build.features.as_ref().is_some_and(|f| !f.is_empty())
            || p.build.board.as_ref().is_some_and(|s| s.ends_with("-v2")));
    if local.is_none() && rev.is_none() && args.build_id.is_none() {
        if let Some(flags) = &p.build.features {
            cache::effective(flags)?;
        }
        if let Some(flags) = &args.features {
            cache::effective(&flags.split(',').map(str::to_owned).collect::<Vec<_>>())?;
        }
    }
    let sources = if from_source {
        eprintln!(
            "Using {}. Cargo build scripts and native workers run with your permissions.",
            local
                .map(|v| v.display().to_string())
                .unwrap_or_else(|| rev.unwrap_or("bundled sources").to_owned())
        );
        Some(source::obtain(args, local, rev)?)
    } else {
        None
    };
    let mut rows = json!({});
    let mut success = true;
    for backend in [Backend::Native, Backend::Picoem] {
        if args.backend != Backend::Both && args.backend != backend {
            continue;
        }
        let mut key = args.clone();
        key.backend = backend;
        ensure!(!stopping.load(Ordering::Relaxed), "build interrupted");
        let result = resolve_build(&key, true, sources.as_ref());
        // Ctrl+C also reaches Cargo. Drop the working copy before returning
        // instead of treating its exit as a reason to build the other backend.
        ensure!(!stopping.load(Ordering::Relaxed), "build interrupted");
        match result {
            Ok(mut b) => {
                if let (Some(rev), Some(src)) = (rev, &sources) {
                    if let Ok(previous) = cache::source_reference(args, rev)
                        && previous["revision"] != src.revision
                    {
                        eprintln!(
                            "{rev} moved from {} to {}",
                            previous["revision"], src.revision
                        );
                        b.metadata["previous_revision"] = previous["revision"].clone();
                    }
                    cache::pin(args, rev, src)?;
                }
                rows[backend.name()] = b.metadata;
            }
            Err(e) if args.backend == Backend::Both => {
                success = false;
                rows[backend.name()] = json!({"error":format!("{e:#}")})
            }
            Err(e) => {
                return Err(e).with_context(|| format!("{} device build failed", backend.name()));
            }
        }
    }
    Ok((
        if args.backend == Backend::Both {
            rows
        } else {
            rows.take()[args.backend.name()].clone()
        },
        success,
    ))
}
fn resolve_build(
    args: &NewKey,
    validate_only: bool,
    source: Option<&source::Sources>,
) -> Result<Build> {
    ensure!(
        args.backend != Backend::Both,
        "choose native or picoem for one key"
    );
    let mut p = load(args)?;
    let mut exact = args.build_id.clone();
    let mut saved_revision = None;
    let settings = settings(&mut p, args.secrets.as_deref(), validate_only)?;
    if let Some(src) = args.restore.as_ref().or(args.store.as_ref())
        && src.join(".cfb-key-lab").is_file()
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
            saved_revision = info["revision"].as_str().map(str::to_owned);
            if let Some(id) = info["build_id"].as_str() {
                ensure!(
                    exact.as_deref().is_none_or(|s| s == id),
                    "stored build_id differs"
                );
                exact = Some(id.to_owned());
            }
            if let Some(r) = info["requested_revision"].as_str() {
                ensure!(
                    p.build.revision.as_deref().is_none_or(|s| s == r),
                    "stored revision differs"
                );
                p.build.revision = Some(r.to_owned());
            }
            p.build.board = info["board"].as_str().map(str::to_owned);
            p.build.features = Some(serde_json::from_value(info["features"].clone())?);
            if let Some(usb) = info.get("usb") {
                p.usb = serde_json::from_value(usb.clone())?;
            }
            p.identity.chip_id = info["identity"].as_str().map(str::to_owned);
        }
    }
    let mut cached = exact
        .as_deref()
        .map(|id| cache::by_id(args, id))
        .transpose()?;
    if let Some(ref entry) = cached {
        let plan = &entry.manifest["plan"];
        if p.build.board.is_none() {
            p.build.board = plan["board"].as_str().map(str::to_owned);
        }
        if p.build.features.is_none() && args.features.is_none() {
            p.build.features = Some(serde_json::from_value(plan["features"].clone())?)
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
    validate_device(&p, &settings)?;
    let phy = if args.profile.is_some() {
        p.usb.phy(p.presence)?
    } else {
        cfbk_phy::PhyData::default()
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
    let requested = p.build.revision.as_deref();
    ensure!(
        args.image.is_none() || (requested.is_none() && exact.is_none() && source.is_none()),
        "cannot select a revision or a build for --image"
    );
    if let Some(src) = source {
        cached = Some(cache::compile(args, board, &features, src)?);
    } else if cached.is_none()
        && (requested.is_some()
            || (args.image.is_none()
                && (board.ends_with("-v2")
                    || (!features.is_empty()
                        && (args.backend == Backend::Picoem
                            || cache::effective(&features)?
                                != cache::effective(&compiled_features())?)))))
    {
        cached = Some(cache::find(args, board, &features, requested)?);
    }
    if let Some(artifact) = &cached {
        let plan = &artifact.manifest["plan"];
        let enabled = cache::expand(&cache::recorded(&artifact.manifest)?, &features)?;
        ensure!(
            plan["backend"] == args.backend.name()
                && plan["target"] == compiler::target(args.backend)
                && plan["board"] == board
                && plan["enabled"] == json!(enabled),
            "requested settings differ from build"
        );
        if let Some(rev) = requested {
            let pinned = if let Some(saved) = saved_revision.as_ref() {
                json!(saved)
            } else if cache::commit_id(rev) {
                json!(rev.to_ascii_lowercase())
            } else if let Some(src) = source {
                json!(src.revision)
            } else {
                cache::pinned_revision(args, rev, plan)?
            };
            ensure!(
                pinned == plan["revision"],
                "build.revision conflicts with the selected build id"
            );
        }
        if args.backend == Backend::Native {
            ensure!(
                plan["protocol"] == crate::native_info::PROTOCOL,
                "incompatible worker protocol"
            )
        }
        features = serde_json::from_value(plan["features"].clone())?;
    }
    let mut executable = std::env::current_exe()?;
    let mut tmp = None;
    let mut embedded = None;
    let image = match args.backend {
        Backend::Native => {
            ensure!(args.image.is_none(), "--image requires picoem");
            if let Some(ref entry) = cached {
                executable = entry.path.clone()
            } else {
                features = compiled_features();
            }
            None
        }
        Backend::Both => bail!("choose a single backend"),
        Backend::Picoem => {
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
                let path = path.canonicalize()?;
                let bytes = fs::read(&path)?;
                let elf = crate::image::elf::Elf::parse(&bytes)
                    .map_err(anyhow::Error::msg)
                    .context("invalid firmware ELF")?;
                ensure!(
                    bytes.get(18..20) == Some(&40_u16.to_le_bytes()[..])
                        && !elf.segments.is_empty(),
                    "expected an ARM ELF with loadable segments"
                );
                path
            } else if let Some(ref entry) = cached {
                entry.path.clone()
            } else {
                let bytes = if display { SCREEN } else { ELF };
                ensure!(
                    !bytes.is_empty(),
                    "no bundled firmware, use --image <combined.elf>"
                );
                if validate_only {
                    embedded = Some(format!("{:x}", Sha256::digest(bytes)));
                    PathBuf::new()
                } else {
                    let file = tempfile::NamedTempFile::new()?;
                    fs::write(file.path(), bytes)?;
                    let path = file.path().to_owned();
                    tmp = Some(file);
                    path
                }
            };
            Some(path)
        }
    };
    let hash = if let Some(hash) = embedded {
        hash
    } else {
        digest(image.as_ref().unwrap_or(&executable))?
    };
    let enabled = if let Some(entry) = &cached {
        serde_json::from_value(entry.manifest["plan"]["enabled"].clone())?
    } else {
        cache::effective(&features)?
    };
    let mut metadata = json!({"version":env!("CFBK_RELEASE_VERSION"),"backend":args.backend.name(),"sha256":hash,
        "board":board,"features":features,"enabled":enabled,"vid":p.usb.ids().0,"pid":p.usb.ids().1,
        "interfaces":(["fido","ccid","otp"].into_iter().filter(|s|p.usb.has(s)).collect::<Vec<_>>()),
        "auto_touch_ms":if args.auto {args.auto_touch_ms} else {0},
        "presence":if display {"panel"} else if args.auto {"auto"} else if args.free_button {"button"} else {"manual"}});
    metadata["control_api"] = json!(1);
    metadata["emulator_revision"] = json!(source::REVISION);
    metadata["presence_timeout_s"] = json!(phy.presence_timeout);
    metadata["configured"] = json!(
        settings
            .as_object()
            .into_iter()
            .flat_map(|o| o.keys())
            .collect::<Vec<_>>()
    );
    metadata["requested_revision"] = json!(requested);
    metadata["target"] = json!(compiler::target(args.backend));
    if let Some(entry) = &cached {
        let m = &entry.manifest;
        metadata["worker"] = m["worker"].clone();
        metadata["build_id"] = m["build_id"].clone();
        metadata["revision"] = m["plan"]["revision"].clone();
        metadata["source_hash"] = m["plan"]["source_hash"].clone();
        metadata["source"] = m["origin"].clone();
        metadata["modified"] = m["modified"].clone();
    } else if args.image.is_some() {
        metadata["source"] = json!("external");
        metadata["revision"] = Value::Null;
    } else {
        metadata["source"] = json!("builtin");
        metadata["revision"] = json!(source::REVISION);
        metadata["source_hash"] = json!(source::BUILTIN);
        if image.is_none() {
            metadata["worker"] = crate::native_info::identity();
        }
    }
    Ok(Build {
        executable,
        metadata,
        display,
        settings,
        phy,
        image,
        _temp: tmp,
        _lease: cached.map(|entry| entry.lock),
        usb: p.usb,
        identity: p.identity.chip_id,
    })
}
