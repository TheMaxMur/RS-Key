// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Read-only preflight. Never fetch sources, install targets, import USB or
//! run a build script just to explain what a profile needs.
use super::*;

pub(in crate::app) fn check(args: &NewKey, local: Option<&Path>, build: bool) -> (Value, bool) {
    let mut row = host::doctor();
    row["control_api"] = json!(1);
    row["native_protocol"] = json!(crate::native_info::PROTOCOL);
    row["bundled_revision"] = json!(source::REVISION);
    row["source_hash"] = json!(source::BUILTIN);
    row["bootrom"] = json!(!ROM.is_empty());
    let mut ok = true;
    for backend in [Backend::Native, Backend::Picoem] {
        if args.backend != Backend::Both && args.backend != backend {
            continue;
        }
        let mut key = args.clone();
        key.backend = backend;
        let result = inspect(&key, local, build, row["host"] == true);
        ok &= result[if build { "build_ready" } else { "run_ready" }] == true;
        row["backends"][backend.name()] = result;
    }
    row["ok"] = json!(ok);
    (row, ok)
}
fn inspect(key: &NewKey, local: Option<&Path>, build: bool, host: bool) -> Value {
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
    let usb =
        key.export_only || key.usbredir.is_some() && cfg!(unix) || host && key.usbredir.is_none();
    if !usb {
        issue(
            "host_usb",
            "Check the USB/IP client and permissions or use --export-only".into(),
        )
    }
    let mut ready = true;
    let origin = match load(key) {
        Ok(mut profile) => {
            if let Err(e) = settings(&mut profile, None, true) {
                issue("invalid_profile", e.to_string());
                ready = false;
            }
            let requested = key
                .features
                .as_deref()
                .map(|list| list.split(',').map(str::to_owned).collect::<Vec<_>>());
            let flags = requested.as_ref().or(profile.build.features.as_ref());
            if requested.is_some() && profile.build.features.is_some()
                || flags.is_some_and(|f| cache::effective(f).is_err())
                || (key.backend == Backend::Picoem && profile.usb.serial.is_some())
                || profile.build.board.as_deref().is_some_and(|s| {
                    s != "default"
                        && s != DISPLAY
                        && !(s == "waveshare-rp2350-touch-lcd-2.8-v2"
                            && key.backend == Backend::Picoem)
                })
            {
                ready = false;
                issue(
                    "incompatible",
                    "Check build.board, build.features and usb.serial for this backend".into(),
                );
            }
            if let Some(path) = local {
                if !path.join("tools/emu/native/Cargo.toml").is_file()
                    || !path.join("firmware/Cargo.toml").is_file()
                {
                    issue(
                        "missing_sources",
                        "Select a compatible RS-Key checkout with --source".into(),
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
                            "Prepare {rev} with rsk-emu build --revision {rev} before going offline"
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
    json!({"run_ready":runtime&&usb,"artifact_ready":runtime,"build_ready":build.then_some(ready),
        "source":origin,"target":compiler::target(key.backend),"tools":tools,"build":plan,
        "offline":key.offline,"dependencies":"not_checked","issues":issues})
}
pub(in crate::app) fn show(data: &Value) {
    println!(
        "rsk-emu {} on {} ({})",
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
    println!("Dependency availability is confirmed by the build.");
}
