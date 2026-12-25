// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use std::{env, fs, os::unix::fs::PermissionsExt, process::Command};

fn choose(dialog: &mut Connection, doctor: &mut Value, path: Option<&Path>) {
    let selected = path.map(|p| p.display().to_string());
    let ctx = egui::Context::default();
    dialog.chooser = Some(Job::spawn(&ctx, move || Ok(selected)));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while dialog.chooser.is_some() {
        assert!(std::time::Instant::now() < deadline);
        let _ = ctx.run(Default::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| dialog.mac(ui, doctor));
        });
    }
}

#[test]
fn macusbip_selection_survives_reopen_and_rejects_a_moved_app() {
    // Keep HOME private without changing the environment of parallel tests.
    const CHILD: &str = "CFBK_TEST_MACUSBIP_HOME";
    let Some(dir) = env::var_os(CHILD) else {
        let home = tempfile::tempdir().unwrap();
        let result = Command::new(env::current_exe().unwrap())
            .arg("macusbip_selection_survives_reopen_and_rejects_a_moved_app")
            .env(CHILD, home.path())
            .env("HOME", home.path())
            .env_remove("CFBK_EMU_MACUSBIP")
            .status()
            .unwrap();
        assert!(result.success());
        assert!(
            home.path()
                .join("Library/Application Support/cfb-Key Emulator/macusbip.json")
                .is_file()
        );
        return;
    };
    assert_eq!(env::var_os("HOME").unwrap(), dir);
    let app = Path::new(&dir).join("Tools/USBIP Client.app");
    let contents = app.join("Contents");
    let exe = contents.join("MacOS/USBIPMac");
    fs::create_dir_all(exe.parent().unwrap()).unwrap();
    fs::write(&exe, []).unwrap();
    fs::write(
        contents.join("Info.plist"),
        r#"<plist version="1.0"><dict>
        <key>CFBundleExecutable</key><string>USBIPMac</string>
        <key>CFBundleIdentifier</key><string>com.tarekwqasfy.usbip</string>
        <key>CFBundleShortVersionString</key><string>1.2.3</string>
        </dict></plist>"#,
    )
    .unwrap();
    let mut dialog = Connection {
        result: json!({"ok":true}),
        ..Default::default()
    };
    let mut doctor = host::doctor();
    choose(&mut dialog, &mut doctor, Some(&app));
    assert!(dialog.message.contains("execute permission"));
    assert_eq!(dialog.result["ok"], true);
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
    choose(&mut dialog, &mut doctor, Some(&app));
    assert!(dialog.message.is_empty() && dialog.result.is_null());
    assert_eq!(doctor["client_path"], json!(exe));
    assert_eq!(doctor["client_version"], "1.2.3");
    assert_eq!(doctor["host"], true);
    choose(&mut dialog, &mut doctor, None);
    assert_eq!(host::doctor()["client_path"], json!(exe));
    let moved = app.with_file_name("Moved.app");
    fs::rename(&app, &moved).unwrap();
    assert_eq!(host::doctor()["host"], false);
    choose(&mut dialog, &mut doctor, Some(&moved));
    assert_eq!(
        host::doctor()["client_path"],
        json!(moved.join("Contents/MacOS/USBIPMac"))
    );
}
