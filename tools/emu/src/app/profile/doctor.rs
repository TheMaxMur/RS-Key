// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Read-only preflight. Never fetch sources, install targets, import USB or
//! run a build script just to explain what a profile needs.
use super::*;

pub(in crate::app) fn check(args: &NewKey, local: Option<&Path>, build: bool) -> (Value, bool) {
    let mut row = host::doctor();
    row["control_api"] = json!(1);
    row["native_protocol"] = json!(crate::native_info::PROTOCOL);
    row["bundled_revision"] = json!(source::REVISION);
    row["source_hash"] = json!(source::BUILTIN);
    let bootrom = !ROM.is_empty() || rp2350_emu::load_pinned_silicon_bootrom().is_ok();
    row["bootrom"] = json!(bootrom);
    let mut ok = true;
    for backend in [Backend::Native, Backend::Picoem] {
        if args.backend != Backend::Both && args.backend != backend {
            continue;
        }
        let mut key = args.clone();
        key.backend = backend;
        let result = inspect(&key, local, build, row["host"] == true, bootrom);
        ok &= result[if build { "build_ready" } else { "run_ready" }] == true;
        row["backends"][backend.name()] = result;
    }
    row["ok"] = json!(ok);
    (row, ok)
}
pub(in crate::app) fn feature_map(
    key: &NewKey,
    local: Option<&Path>,
    revision: Option<&str>,
) -> Result<cache::Features> {
    if let Some(path) = local {
        return cache::checkout(path, key.backend);
    }
    if let Some(id) = &key.build_id {
        return cache::recorded(&cache::by_id(key, id)?.manifest);
    }
    if let Some(rev) = revision {
        source::validate(rev)?;
        let info = cache::source_reference(key, rev)?;
        let hash = info["source_hash"]
            .as_str()
            .context("missing source hash")?;
        cache::validate_id(hash)?;
        let dir = source::unpack(
            &cache::cache_dir(key)?
                .join("sources")
                .join(format!("{hash}.zip")),
            hash,
        )?;
        return cache::checkout(dir.path(), key.backend);
    }
    Ok(cache::bundled()?.clone())
}

fn inspect(key: &NewKey, local: Option<&Path>, build: bool, host: bool, bootrom: bool) -> Value {
    let mut issues = vec![];
    let mut tools = json!({});
    let mut plan = Value::Null;
    let mut issue = |code: &str, reason: String| issues.push(json!({"code":code,"detail":reason}));
    let runtime = match resolve_build(key, true, None) {
        Ok(b) => {
            plan = b.metadata;
            true
        }
        Err(e) => {
            issue("unavailable", format!("{e:#}"));
            false
        }
    };
    let boot = bootrom || key.backend != Backend::Picoem;
    if !boot {
        issue(
            "missing_bootrom",
            "Use an emulator package with the picoem bootrom".into(),
        );
    }
    let usb =
        key.export_only || key.usbredir.is_some() && cfg!(unix) || host && key.usbredir.is_none();
    if !usb {
        issue(
            "host_usb",
            "Check the USB/IP client and permissions or use --export-only".into(),
        )
    }
    let mut ready = true;
    let mut features = Vec::new();
    let mut available = None;
    let origin = match load(key) {
        Ok(mut profile) => {
            if let Err(e) = settings(&mut profile, None, true)
                .and_then(|cfg| validate_device(&profile, &cfg))
                .and_then(|_| profile.usb.phy(profile.presence.take()))
            {
                issue("invalid_profile", e.to_string());
                ready = false;
            }
            let requested = key
                .features
                .as_deref()
                .map(|list| list.split(',').map(str::to_owned).collect::<Vec<_>>());
            match feature_map(key, local, profile.build.revision.as_deref()) {
                Ok(map) => available = Some(map),
                Err(e) if local.is_some() || key.build_id.is_some() || key.offline => {
                    issue("missing_features", e.to_string());
                    ready = false;
                }
                Err(_) => (),
            }
            let flags = requested.as_ref().or(profile.build.features.as_ref());
            features = flags.cloned().unwrap_or_default();
            if requested.is_some() && profile.build.features.is_some()
                || flags.is_some_and(|f| {
                    available
                        .as_ref()
                        .is_some_and(|map| cache::expand(map, f).is_err())
                })
                || (key.backend == Backend::Picoem && profile.usb.serial.is_some())
                || profile.usb.validate().is_err()
                || key.wait_pcsc && !profile.usb.has("ccid")
                || profile.build.board.as_deref().is_some_and(|s| {
                    s != "default"
                        && s != DISPLAY
                        && !(s == DISPLAY_V2 && key.backend == Backend::Picoem)
                })
            {
                ready = false;
                issue(
                    "incompatible",
                    "Check build.board, build.features and usb.serial for this backend".into(),
                );
            }
            if key.backend == Backend::Picoem
                && (key.board.as_deref() == Some("display")
                    || profile
                        .build
                        .board
                        .as_deref()
                        .is_some_and(|s| s != "default"))
            {
                features.push("display".into());
            }
            if let Some(path) = local {
                let manifest = if key.backend == Backend::Picoem {
                    "firmware/trustzone/nonsecure/Cargo.toml"
                } else {
                    "tools/emu/native/Cargo.toml"
                };
                if !path.join(manifest).is_file() || !path.join("firmware/Cargo.toml").is_file() {
                    issue(
                        "missing_sources",
                        format!("{} requires {manifest} in --source", key.backend.name()),
                    );
                    ready = false;
                }
                "local"
            } else if let Some(rev) = profile.build.revision {
                if let Ok(info) = cache::source_reference(key, &rev)
                    && let Some(hash) = info["source_hash"].as_str()
                    && cache::validate_id(hash).is_ok()
                    && cache::cache_dir(key).ok().is_some_and(|root| {
                        digest(root.join("sources").join(format!("{hash}.zip")))
                            .ok()
                            .as_deref()
                            == Some(hash)
                    })
                {
                    "cached"
                } else if key.offline {
                    ready = false;
                    issue(
                        "missing_sources",
                        format!(
                            "Prepare {rev} with cfbk-emu build --revision {rev} before going offline"
                        ),
                    );
                    "missing"
                } else {
                    issue(
                        "unverified_revision",
                        format!("Only an explicit build can fetch {rev}"),
                    );
                    "remote"
                }
            } else {
                "builtin"
            }
        }
        Err(e) => {
            issue("incompatible", format!("{e:#}"));
            ready = false;
            "unknown"
        }
    };
    let mut required = compiler::tools(key.backend);
    if origin == "remote" || (origin == "cached" && !key.offline) {
        required.push("git")
    }
    for name in required {
        let path = compiler::program(name);
        let version = if build {
            compiler::inspect(name).map(Some)
        } else {
            Ok(None)
        };
        match (path, version) {
            (Ok(path), Ok(info)) => tools[name] = json!({"path":path,"version":info}),
            (Err(e), _) | (_, Err(e)) => {
                ready = false;
                issue("missing_tool", format!("{name}: {e}"));
                tools[name] = Value::Null;
            }
        }
    }
    if build && let Err(e) = compiler::check_target(key.backend) {
        issue("missing_target", e.to_string());
        ready = false;
    }
    if key.image.is_some() && build {
        issue(
            "incompatible",
            "Use --image to launch an existing ELF, omit it to compile".into(),
        );
        ready = false;
    }
    let mut dependencies = "not_checked";
    if ready && build && key.offline {
        match offline_dependencies(key, local, &features) {
            Ok(()) => dependencies = "resolved",
            Err(e) => {
                ready = false;
                dependencies = "unavailable";
                issue(
                    "offline_dependencies",
                    format!("Check the local source and Cargo cache: {e:#}"),
                );
            }
        }
    }
    let action = match origin {
        "local" => "Build a private copy of the selected checkout",
        "remote" => "Fetch the requested revision and build the device",
        "cached" if !key.offline => "Check the remote revision before reusing a build",
        "missing" | "unknown" => "Resolve the source errors first",
        _ if runtime => "Start with the available device",
        "cached" => "Build from the cached revision without network access",
        _ => "Build from the included sources",
    };
    json!({"available_features":available,"run_ready":runtime&&usb&&boot&&local.is_none(),"artifact_ready":runtime&&local.is_none(),"build_ready":build.then_some(ready),
        "action":action,
        "source":origin,"target":compiler::target(key.backend),"tools":tools,"build":plan,
        "offline":key.offline,"dependencies":dependencies,"issues":issues})
}

// Resolve the lock offline in a private copy. Run Cargo outside that copy so
// the supplied tree cannot select a rustc wrapper through .cargo/config.toml.
fn offline_dependencies(key: &NewKey, local: Option<&Path>, features: &[String]) -> Result<()> {
    let tmp = store::temporary().tempdir()?;
    let profile = load(key)?;
    let mut check = key.clone();
    if local.is_some() || profile.build.revision.is_none() {
        check.cache = Some(tmp.path().to_owned());
    }
    let src = source::obtain(&check, local, profile.build.revision.as_deref())?;
    let mut cmd = compiler::cargo(key, tmp.path(), "tree");
    let manifest = match key.backend {
        Backend::Native => "tools/emu/native/Cargo.toml",
        Backend::Picoem => "firmware/Cargo.toml",
        Backend::Both => bail!("choose a single backend"),
    };
    cmd.arg("--manifest-path")
        .arg(src.dir.path().join(manifest))
        .arg("--frozen")
        .args(["--depth", "0", "--features", &features.join(",")]);
    if key.backend == Backend::Picoem {
        cmd.args(["--target", compiler::target(key.backend)]);
    }
    let out = cmd.output()?;
    ensure!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}
pub(in crate::app) fn show(data: &Value) {
    println!(
        "cfbk-emu {} on {} ({})",
        data["version"], data["os"], data["arch"]
    );
    if let Some(rows) = data["backends"].as_object() {
        for (name, row) in rows {
            println!(
                "{name}  run {}  build {}  sources {}",
                row["run_ready"],
                if row["build_ready"].is_null() {
                    "not checked".into()
                } else {
                    row["build_ready"].to_string()
                },
                row["source"]
            );
            if let Some(tools) = row["tools"].as_object() {
                for (tool, info) in tools {
                    if let Some(path) = info["path"].as_str() {
                        println!(
                            "  {tool}  {path}  {}",
                            info["version"].as_str().unwrap_or_default()
                        )
                    }
                }
            }
            if let Some(issues) = row["issues"].as_array() {
                for issue in issues {
                    println!("  {}", issue["detail"].as_str().unwrap_or_default())
                }
            }
        }
    }
    println!("Use --build --offline to check local Cargo dependency resolution.");
}
