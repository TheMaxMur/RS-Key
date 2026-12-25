// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use Kind::{Device, Profile, Snapshot};

#[derive(Subcommand)]
pub(in crate::app) enum Operation {
    /// Prepare a stopped device in the local library.
    Create {
        destination: String,
        #[command(flatten)]
        key: Box<NewKey>,
    },
    Clone {
        source: String,
        name: String,
    },
    Rename {
        device: String,
        name: String,
    },
    Delete {
        device: String,
        #[arg(long)]
        yes: bool,
    },
    Export {
        source: String,
        #[arg(long)]
        snapshot: bool,
        #[arg(long)]
        output: PathBuf,
    },
    Import {
        file: PathBuf,
        name: String,
    },
    Profile {
        #[command(subcommand)]
        command: Profiles,
    },
}
#[derive(Subcommand)]
pub(in crate::app) enum Profiles {
    List,
    Validate {
        file: PathBuf,
    },
    Show {
        name: String,
    },
    Import {
        file: PathBuf,
        name: String,
    },
    Delete {
        name: String,
        #[arg(long)]
        yes: bool,
    },
}
#[derive(Args)]
pub(in crate::app) struct SnapArgs {
    operation: String,
    source: Option<String>,
    name: Option<String>,
    #[arg(long)]
    store: Option<PathBuf>,
    #[arg(long)]
    yes: bool,
}

fn confirm(yes: bool) -> Result<()> {
    ensure!(yes, "confirm deletion with --yes");
    Ok(())
}
pub(in crate::app) fn snapshots(a: SnapArgs) -> Result<Value> {
    if let Some(path) = a.store {
        ensure!(
            a.source.is_none() && a.name.is_none(),
            "use snapshot DEST --store PATH"
        );
        return store::snapshot(
            &path,
            Path::new(&a.operation),
            control::stop_flag()?.as_ref(),
        );
    }
    let source = || a.source.as_deref().context("missing source");
    let name = || a.name.as_deref().context("missing name");
    match a.operation.as_str() {
        "list" => list(Snapshot),
        "show" => Ok(Catalog::open()?.find(Snapshot, source()?)?.info),
        "describe" => Catalog::open()?.describe(source()?, name()?),
        "rename" => Catalog::open()?.rename(Snapshot, source()?, name()?),
        "delete" => {
            confirm(a.yes)?;
            Catalog::open()?.remove_entry(Snapshot, source()?)
        }
        "create" => snapshot(source()?, name()?),
        _ => bail!(
            "snapshot list | create DEVICE NAME | show NAME | describe NAME TEXT | rename FROM TO | delete NAME --yes"
        ),
    }
}
pub(in crate::app) fn snapshot(device: &str, name: &str) -> Result<Value> {
    let cat = Catalog::open()?;
    let e = cat.find(Device, device)?;
    let path = named_path(e.name());
    if path.exists() && !ipc::abandoned(&path) {
        drop(cat);
        let s = ipc::request(&path, json!({"action":"status"}))?;
        ensure!(s["device_id"] == e.info["id"], "stale: instance changed");
        return ipc::request(
            &path,
            json!({"action":"snapshot","name":name,"session":s["session"],"attachment":s["attachment"]}),
        );
    }
    cat.duplicate(Device, device, Snapshot, name)
}
pub(in crate::app) fn list(kind: Kind) -> Result<Value> {
    if !root()?.exists() {
        return Ok(json!([]));
    }
    Ok(Value::Array(
        Catalog::open()?
            .entries(kind)?
            .into_iter()
            .map(|mut e| {
                if kind == Device {
                    match e.availability() {
                        Ok((reserved, interrupted)) => {
                            e.info["reserved"] = json!(reserved);
                            e.info["interrupted"] = json!(interrupted);
                        }
                        Err(_) => e.info["unavailable"] = json!(true),
                    }
                }
                Ok(e.info)
            })
            .collect::<Result<Vec<_>>>()?,
    ))
}
pub(in crate::app) fn devices() -> Result<Value> {
    let mut rows: Vec<Value> = serde_json::from_value(list(Device)?)?;
    for r in &mut rows {
        r["process"] = json!(false);
        r["state"] = json!(if r["unavailable"] == true {
            "fault"
        } else if r["reserved"] == true {
            "reserved"
        } else if r["interrupted"] == true {
            "interrupted"
        } else {
            "stopped"
        });
    }
    for path in endpoints()? {
        if ipc::starting(&path) {
            let name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .context("invalid key endpoint")?;
            if let Some(entry) = rows.iter_mut().find(|r| {
                r["name"]
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case(name))
            }) {
                entry["state"] = json!("starting");
            } else {
                rows.push(json!({"name":name,"state":"starting","process":false,"reserved":true}));
            }
            continue;
        }
        let Ok(s) = ipc::request(&path, json!({"action":"status"})) else {
            continue;
        };
        if let Some(entry) = rows
            .iter_mut()
            .find(|r| r["id"].is_string() && r["id"] == s["device_id"])
        {
            for k in [
                "control",
                "process",
                "usb",
                "ready",
                "session",
                "controller",
                "state",
                "fault",
                "interrupted",
                "waiting",
                "host",
                "listening",
                "paused",
                "attachment",
            ] {
                entry[k] = s[k].clone();
            }
        } else {
            rows.push(s)
        }
    }
    Ok(Value::Array(rows))
}
pub(in crate::app) fn profile_path(name: &str) -> Result<PathBuf> {
    Ok(Catalog::open()?
        .find(Profile, name)?
        .dir
        .join("profile.toml"))
}
impl Operation {
    pub(in crate::app) fn execute(self) -> Result<Value> {
        match self {
            Self::Create { destination, key } => create(&destination, *key),
            Self::Clone { source, name } => {
                Catalog::open()?.duplicate(Device, &source, Device, &name)
            }
            Self::Rename { device, name } => Catalog::open()?.rename(Device, &device, &name),
            Self::Delete { device, yes } => {
                confirm(yes)?;
                Catalog::open()?.remove_entry(Device, &device)
            }
            Self::Export {
                source,
                snapshot,
                output,
            } => archive::export(if snapshot { Snapshot } else { Device }, &source, &output),
            Self::Import { file, name } => archive::import(&file, &name),
            Self::Profile { command } => match command {
                Profiles::List => list(Profile),
                Profiles::Show { name } => Ok(Catalog::open()?.find(Profile, &name)?.info),
                Profiles::Validate { file } => {
                    profile::document(&profile::read_profile(&file)?)?;
                    Ok(json!({"valid":true}))
                }
                Profiles::Import { file, name } => {
                    let text = fs::read_to_string(file)?;
                    profile::document(&text)?;
                    let cat = Catalog::open()?;
                    let stage = store::temporary().tempdir_in(&cat.path)?;
                    fs::write(stage.path().join("profile.toml"), text)?;
                    cat.publish(Profile, &name, None, stage, "")
                }
                Profiles::Delete { name, yes } => {
                    confirm(yes)?;
                    Catalog::open()?.remove_entry(Profile, &name)
                }
            },
        }
    }
}
