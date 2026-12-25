// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! The installed user interface as seen by an application with no desktop,
//! drivers, Python installation or physical key.
use serde_json::Value;
use std::fs;
#[cfg(unix)]
use std::path::Path;
use std::process::{Command, Output};

struct Labless(tempfile::TempDir);
impl Labless {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }
    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cfbk-emu"));
        cmd.current_dir(self.0.path())
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env("XDG_RUNTIME_DIR", self.0.path())
            .env("CFBK_EMU_HOME", self.0.path().join("lib"));
        cmd
    }
    fn run(&self, args: &[&str]) -> Output {
        self.capture(self.command(), args)
    }
    fn capture(&self, mut cmd: Command, args: &[&str]) -> Output {
        cmd.args(args);
        // A Windows owner can inherit the caller's pipes. Match the SDK and
        // wait for the launcher to exit, without waiting for the key to stop.
        if cfg!(windows) && args.first() == Some(&"start") {
            use std::io::{Read, Seek};
            let read = |mut file: fs::File| {
                let mut bytes = Vec::new();
                file.rewind().unwrap();
                file.read_to_end(&mut bytes).unwrap();
                bytes
            };
            let out = tempfile::tempfile_in(self.0.path()).unwrap();
            let err = tempfile::tempfile_in(self.0.path()).unwrap();
            let status = cmd
                .stdout(out.try_clone().unwrap())
                .stderr(err.try_clone().unwrap())
                .status()
                .unwrap();
            return Output {
                status,
                stdout: read(out),
                stderr: read(err),
            };
        }
        cmd.output().unwrap()
    }
    fn ok(&self, args: &[&str]) -> Value {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }
    fn fails(&self, args: &[&str], why: &str) {
        let out = self.run(args);
        assert!(!out.status.success(), "{args:?}");
        let msg = String::from_utf8_lossy(&out.stderr);
        assert!(msg.contains(why) && !msg.contains("panicked"), "{msg}");
    }
}
#[cfg(unix)]
impl Drop for Labless {
    fn drop(&mut self) {
        for name in ["one", "two"] {
            let _ = self.run(&["stop", "--name", name]);
        }
    }
}
#[cfg(windows)]
#[test]
fn owner_delivers_stop_to_a_slow_pipe_reader() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    use std::time::Duration;

    let app = Labless::new();
    let control = app.0.path().join("key.sock");
    let mut child = Command::new(env!("CARGO_BIN_EXE_cfbk-emu"))
        .args(["serve", "--export-only", "--offline", "--control"])
        .arg(&control)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let status: Value = serde_json::from_str(&line).unwrap();
    let mut pipe = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fs::read_to_string(&control).unwrap())
        .unwrap();
    writeln!(pipe, r#"{{"v":1,"id":7,"action":"stop"}}"#).unwrap();
    std::thread::sleep(Duration::from_millis(250));
    line.clear();
    BufReader::new(pipe).read_line(&mut line).unwrap();
    assert!(child.wait().unwrap().success());
    let reply: Value = serde_json::from_str(&line).expect("missing stop reply");
    assert_eq!(reply["id"], 7);
    assert_eq!(reply["result"]["session"], status["session"]);
    assert_eq!(reply["result"]["process"], false);
    assert!(!control.exists());
}

#[test]
#[cfg(unix)]
fn independent_owners_record_and_restore_without_claiming_host_usb() {
    let app = Labless::new();
    let first = app.ok(&[
        "start",
        "--name",
        "one",
        "--export-only",
        "--record",
        "reports",
    ]);
    assert_eq!(first["ready"], false);
    assert_eq!(first["listening"], true);
    assert!(first["export_port"].as_u64().unwrap() > 0);
    app.fails(
        &["start", "--name", "one", "--export-only"],
        "already in use",
    );
    let other = app.ok(&["start", "--name", "two", "--export-only"]);
    assert_ne!(other["session"], first["session"]);
    app.fails(&["status"], "expected one key");
    app.fails(
        &[
            "stop",
            "--name",
            "one",
            "--session",
            other["session"].as_str().unwrap(),
        ],
        "stale",
    );
    let lease = app.ok(&["claim", "--name", "one"]);
    app.fails(&["claim", "--name", "one"], "busy");
    app.fails(&["restore", "--name", "one"], "busy");
    app.ok(&[
        "yield",
        "--name",
        "one",
        "--lease",
        lease["lease"].as_str().unwrap(),
    ]);
    let restored = app.ok(&["restore", "--name", "one"]);
    assert_eq!(restored["session"], first["session"]);
    assert!(restored["seq"].as_u64().unwrap() > first["seq"].as_u64().unwrap());
    app.ok(&["stop", "--name", "one"]);
    assert_eq!(app.ok(&["status"])["session"], other["session"]);
    let path = Path::new(first["record"].as_str().unwrap());
    let zip = path.join("trace.zip");
    let events = app.ok(&["show-trace", zip.to_str().unwrap()]);
    assert_eq!(events, app.ok(&["show-trace", "reports"]));
    assert_eq!(events["complete"], true);
    assert_eq!(events["stats"]["counts"]["restore"], 1);
    let repro = app.ok(&[
        "reproduce",
        zip.to_str().unwrap(),
        "--export-only",
        "--name",
        "one",
    ]);
    assert_eq!(repro["source_session"], first["session"]);
    assert_ne!(repro["session"], first["session"]);
    assert_eq!(repro["ready"], false);
    let inspected = app.ok(&["inspect", "--name", "one"]);
    assert!(inspected["events"].is_array());
    app.ok(&["stop", "--name", "one"]);
    let repeat = repro["record"].as_str().unwrap();
    let copy = app.ok(&["show-trace", repeat]);
    assert_eq!(copy["source_session"], first["session"]);
    let comparison = app.ok(&["compare", zip.to_str().unwrap(), repeat]);
    assert_eq!(comparison["full_history"], true);
    assert!(comparison["first_difference"].is_number());
    app.fails(
        &[
            "reproduce",
            zip.to_str().unwrap(),
            "--export-only",
            "--auto",
        ],
        "different build: presence",
    );
}
#[test]
#[cfg(unix)]
fn profile_configures_a_fresh_key_once_and_restores_independent_snapshots() {
    use std::os::unix::fs::PermissionsExt;
    let app = Labless::new();
    let root = app.0.path();
    fs::write(
        root.join("key.toml"),
        r#"version = 1
[identity]
chip_id = "0123456789abcdef"
[usb]
vidpid = "Yubikey5"
interfaces = ["fido","ccid"]
[presence]
timeout = 10
[fido]
pin = { secret = "local" }
min_pin_length = 5
always_uv = true
[piv]
pin = "724195"
puk = "82503764"
[openpgp]
user_pin = "569284"
admin_pin = "49563817"
[oath]
password = { secret = "oath" }
"#,
    )
    .unwrap();
    let private = root.join("pins.toml");
    fs::write(&private, "local='765102'\noath='only-for-local-tests'").unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o644)).unwrap();
    app.fails(
        &[
            "start",
            "--profile",
            "key.toml",
            "--secrets",
            "pins.toml",
            "--export-only",
        ],
        "private",
    );
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
    app.ok(&[
        "prepare",
        "copy",
        "--profile",
        "key.toml",
        "--secrets",
        "pins.toml",
    ]);
    for name in ["one", "two"] {
        let row = app.ok(&[
            "start",
            "--name",
            name,
            "--restore",
            "copy",
            "--record",
            "logs",
            "--export-only",
        ]);
        assert_eq!(row["build"]["vid"], 0x1050);
        app.ok(&["restore", "--name", name]);
        app.ok(&["stop", "--name", name]);
        for file in ["report.json", "index.html"] {
            let text =
                fs::read_to_string(Path::new(row["record"].as_str().unwrap()).join(file)).unwrap();
            for private in [
                "only-for-local-tests",
                "pins.toml",
                "key.toml",
                "0123456789abcdef",
            ] {
                assert!(!text.contains(private));
            }
        }
    }
    app.ok(&[
        "start",
        "--name",
        "one",
        "--export-only",
        "--restore",
        "copy",
        "--store",
        "persistent",
    ]);
    app.fails(&["snapshot", "busy", "--store", "persistent"], "in use");
    app.fails(&["restore", "--name", "one"], "unsupported");
    app.ok(&["stop", "--name", "one"]);
    app.ok(&["snapshot", "second", "--store", "persistent"]);
    app.ok(&[
        "start",
        "--name",
        "one",
        "--export-only",
        "--store",
        "persistent",
    ]);
}
#[test]
fn legacy_prepared_state_requires_the_recorded_board_features_and_flash() {
    use sha2::{Digest, Sha256};
    let app = Labless::new();
    let directory = app.0.path().join("prepared");
    let row = app.ok(&[
        "start",
        "--name",
        "one",
        "--export-only",
        "--store",
        "prepared",
    ]);
    app.ok(&["stop", "--name", "one"]);
    let build = &row["build"];
    let bytes = fs::read(directory.join("native.store")).unwrap();
    let hash = format!("{:x}", Sha256::digest(&bytes));
    let mut manifest = serde_json::json!({"format":"cfb-key-lab-store-v1", "lab":"2.2.0",
        "version":1,"provisioner":1,"features":build["features"],"board":build["board"],
        "state":{"native":{"native.store":hash}},"builds":{"native":build}});
    fs::remove_file(directory.join(".build.json")).unwrap();
    let write = |m: &Value| fs::write(directory.join("manifest.json"), m.to_string()).unwrap();
    let start = [
        "start",
        "--name",
        "two",
        "--export-only",
        "--restore",
        "prepared",
    ];
    write(&manifest);
    app.ok(&start);
    app.ok(&["stop", "--name", "two"]);
    assert_eq!(fs::read(directory.join("native.store")).unwrap(), bytes);
    for (field, value) in [
        ("backend", serde_json::json!("picoem")),
        ("board", serde_json::json!("other")),
        ("features", serde_json::json!(["unknown"])),
    ] {
        let mut bad = manifest.clone();
        bad["builds"]["native"][field] = value;
        write(&bad);
        app.fails(&start, "incompatible prepared snapshot");
    }
    manifest["state"]["native"]["native.store"] = serde_json::json!("damaged");
    write(&manifest);
    app.fails(&start, "snapshot changed");
}

#[test]
fn rejects_project_commands_and_invalid_profiles_before_creating_a_key() {
    let app = Labless::new();
    assert_eq!(app.ok(&["build"])["backend"], "native");
    app.fails(&["build", "--image", "test.elf"], "--image requires picoem");
    for cmd in ["run", "test", "--yubico"] {
        assert!(!app.run(&[cmd]).status.success());
    }
    for text in [
        "version=1\n[presence]\ntimeout=9",
        "version=1\n[usb]\ninterfaces=['otp']",
        "version=1\n[fido]\npin=''",
        "version=1\n[usb]\ninterfaces=['fido','fido']",
        "version=1\n[project]\ncommand='sensitive-marker'",
    ] {
        fs::write(app.0.path().join("bad.toml"), text).unwrap();
        let out = app.run(&["build", "--profile", "bad.toml"]);
        assert!(!out.status.success());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("sensitive-marker"));
    }
}

#[test]
#[cfg(unix)]
fn interrupting_build_discards_sources_and_skips_the_next_backend() {
    use std::os::unix::fs::PermissionsExt;

    let app = Labless::new();
    let root = app.0.path();
    let scratch = root.join("scratch");
    fs::create_dir(&scratch).unwrap();
    // Interrupt at the first compiler probe, while the unpacked sources are live.
    let probe = root.join("rustc");
    fs::write(
        &probe,
        "#!/bin/sh\necho probe >> calls\nkill -INT \"$PPID\"\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(probe, fs::Permissions::from_mode(0o700)).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_cfbk-emu"))
        .current_dir(root)
        .env("TMPDIR", &scratch)
        .env("PATH", root)
        .args([
            "build",
            "--backend",
            "both",
            "--features",
            "strict-up",
            "--offline",
            "--cache",
            "cache",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert_eq!(fs::read_to_string(root.join("calls")).unwrap(), "probe\n");
    assert_eq!(fs::read_dir(scratch).unwrap().count(), 0);
    assert!(String::from_utf8_lossy(&result.stderr).contains("build interrupted"));
    assert_eq!(
        app.ok(&["cache", "list", "--cache", "cache"]),
        serde_json::json!([])
    );
}

#[test]
#[cfg(unix)]
fn interrupting_preparation_discards_the_working_copy() {
    use rustix::process::{Pid, Signal, kill_process};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let app = Labless::new();
    let root = app.0.path();
    let scratch = root.join("scratch");
    fs::create_dir(&scratch).unwrap();
    fs::write(root.join("key.toml"), "version=1\n[presence]\ntimeout=10").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_cfbk-emu"))
        .current_dir(root)
        .env("TMPDIR", &scratch)
        .args(["prepare", "snapshot", "--profile", "key.toml"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(30);
    // Interrupt after temporary state exists, not while the process is still starting.
    while !fs::read_dir(&scratch)
        .unwrap()
        .any(|entry| entry.unwrap().path().join("store/.cfb-key-lab").is_file())
    {
        assert!(child.try_wait().unwrap().is_none() && Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    kill_process(Pid::from_child(&child), Signal::INT).unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(!result.status.success());
    assert!(!root.join("snapshot").exists());
    assert!(fs::read_dir(scratch).unwrap().next().is_none());
    assert!(String::from_utf8_lossy(&result.stderr).contains("preparation interrupted"));
}

#[test]
#[cfg(unix)]
fn a_named_owner_can_restart_after_a_crash_without_stealing_a_live_name() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let app = Labless::new();
    let mut child = Command::new(env!("CARGO_BIN_EXE_cfbk-emu"))
        .current_dir(app.0.path())
        .env("XDG_RUNTIME_DIR", app.0.path())
        .env("CFBK_EMU_HOME", app.0.path().join("lib"))
        .args(["serve", "--name", "one", "--export-only"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let first: Value = serde_json::from_str(&line).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();

    let args = ["start", "--name", "one", "--export-only"];
    let next = app.ok(&args);
    assert_ne!(first["session"], next["session"]);
    app.fails(&args, "already in use");
    assert_eq!(
        app.ok(&["status", "--name", "one"])["session"],
        next["session"]
    );
}

#[cfg(target_os = "macos")]
#[test]
fn owner_loss_interrupts_the_importer_during_attachment() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    let app = Labless::new();
    let helper = app.0.path().join("importer");
    fs::write(
        &helper,
        r#"#!/bin/sh
trap 'touch detached; exit 0' INT
touch attaching
for i in 1 2 3 4 5 6 7 8; do sleep 1; done
"#,
    )
    .unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = app
        .command()
        .env("CFBK_EMU_MACUSBIP", helper)
        .args(["serve", "--name", "one"])
        .spawn()
        .unwrap();
    let observed = |name: &str| {
        let until = Instant::now() + Duration::from_secs(5);
        while !app.0.path().join(name).exists() {
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    };
    let attaching = observed("attaching");
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(attaching, "importer never started");
    assert!(observed("detached"), "importer outlived its owner");
}

#[test]
fn interrupted_saved_owner_is_visible_until_a_clean_shutdown() {
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpStream;
    use std::process::Stdio;
    use std::time::Duration;

    let app = Labless::new();
    let saved = app.ok(&["create", "one"]);
    let mut child = Command::new(env!("CARGO_BIN_EXE_cfbk-emu"))
        .current_dir(app.0.path())
        .env("XDG_RUNTIME_DIR", app.0.path())
        .env("CFBK_EMU_HOME", app.0.path().join("lib"))
        .args([
            "serve",
            "--device",
            "one",
            "--export-only",
            "--record",
            "reports",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let first: Value = serde_json::from_str(&line).unwrap();
    let other = app.ok(&["start", "--name", "two", "--export-only"]);
    let mut client = TcpStream::connect(format!("127.0.0.1:{}", first["export_port"])).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    let closed = client.read(&mut [0]);
    let listing = app.ok(&["list"]);
    let row = listing
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == saved["id"])
        .unwrap();
    let live = app.ok(&["status"]);
    app.ok(&["stop", "--name", "two"]);
    assert_eq!(other["session"], live["session"]);
    assert!(
        matches!(closed, Ok(0))
            || closed.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
    );
    assert_eq!(row["process"], false);
    assert_eq!(row["interrupted"], true, "{row}");
    let report = app
        .0
        .path()
        .join("reports")
        .join(first["session"].as_str().unwrap())
        .join("report.json");
    let trace: Value = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
    assert_eq!(trace["complete"], false);
    app.ok(&["snapshot", "create", "one", "recovered"]);
    app.ok(&["create", "copy", "--snapshot", "recovered"]);
    let next = app.ok(&["start", "--device", "one", "--export-only"]);
    app.ok(&["stop", "--name", "one"]);
    assert_eq!(next["device_id"], saved["id"]);
    assert_ne!(first["session"], next["session"]);
    assert_eq!(next["interrupted"], true);
    let rows = app.ok(&["list"]);
    assert_eq!(rows.as_array().unwrap().len(), 2);
    assert!(
        rows.as_array()
            .unwrap()
            .iter()
            .all(|row| row["interrupted"] == false),
        "{rows}"
    );
}

#[cfg(unix)]
#[test]
fn control_handoff_ends_the_old_display_contact_and_rejects_late_input() {
    let app = Labless::new();
    app.ok(&[
        "start",
        "--name",
        "one",
        "--board",
        "display",
        "--export-only",
    ]);
    for op in ["take-control", "yield"] {
        let token = app.ok(&["claim", "--name", "one"])["lease"].clone();
        let pressed = display_request(
            &app,
            serde_json::json!({"action":"press","duration":60000,"x":1,"y":1,"lease":token}),
        );
        assert_eq!(pressed["result"]["delivered"], true);
        if op == "yield" {
            app.ok(&[op, "--name", "one", "--lease", token.as_str().unwrap()]);
        } else {
            app.ok(&[op, "--name", "one"]);
        }
        let next = app.ok(&["claim", "--name", "one"]);
        let late = display_request(&app, serde_json::json!({"action":"release","lease":token}));
        let start = std::time::Instant::now();
        while app.ok(&["status", "--name", "one"])["touch_pending"] != false {
            assert!(
                start.elapsed().as_secs() < 3,
                "{op}: the previous contact is still held"
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert_eq!(late["error"]["code"], "stale", "{late}");
        app.ok(&[
            "yield",
            "--name",
            "one",
            "--lease",
            next["lease"].as_str().unwrap(),
        ]);
    }
}

#[test]
fn command_help_and_validation_are_headless() {
    let app = Labless::new();
    let out = app.run(&["--help"]);
    assert!(out.status.success());
    let help = String::from_utf8(out.stdout).unwrap();
    for group in [
        "Device management",
        "cfbk-emu snapshot create personal baseline",
        "cfbk-emu start --snapshot baseline --name trial",
        "Input",
        "Configuration",
        "Diagnostics",
        "raw --help",
    ] {
        assert!(help.contains(group), "{help}");
    }
    app.fails(&["--yubico"], "cfbk-emu raw");
    app.fails(
        &[
            "start",
            "--store",
            "unused",
            "--profile",
            "missing.toml",
            "--export-only",
            "--sudo-usbip",
        ],
        "--export-only",
    );
    assert!(!app.0.path().join("unused").exists());
    for text in [
        "version=1\n[fido]\npin=123",
        "version=1\n[fido]\npin={secret='private-marker'}",
    ] {
        fs::write(app.0.path().join("bad.toml"), text).unwrap();
        app.fails(&["prepare", "unused", "--profile", "bad.toml"], "fido.pin");
        assert!(!app.0.path().join("unused").exists());
    }
}

#[test]
#[cfg(unix)]
fn native_worker_serves_real_usb_descriptors_across_attachments() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;
    let app = Labless::new();
    let row = app.ok(&["start", "--name", "one", "--export-only"]);
    assert_eq!(row["build"]["worker"]["protocol"], 1);
    let port = u16::try_from(row["export_port"].as_u64().unwrap()).unwrap();
    for _ in 0..2 {
        let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut import = [0u8; 40];
        import[..4].copy_from_slice(&[1, 17, 128, 3]);
        import[8..16].copy_from_slice(b"cfbk-emu");
        sock.write_all(&import).unwrap();
        let mut device = [0; 320];
        sock.read_exact(&mut device).unwrap();
        assert_eq!(&device[..8], &[1, 17, 0, 3, 0, 0, 0, 0]);
        let mut get = [0u8; 48];
        get[3] = 1;
        get[7] = 7;
        get[15] = 1;
        get[27] = 18;
        get[40..].copy_from_slice(&[128, 6, 0, 1, 0, 0, 18, 0]);
        sock.write_all(&get).unwrap();
        let mut reply = [0; 66];
        sock.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..8], &[0, 0, 0, 3, 0, 0, 0, 7]);
        assert_eq!(&reply[48..50], &[18, 1]);
        assert_eq!(&reply[56..60], &[9, 18, 210, 241]);
    }
}

#[test]
fn doctor_distinguishes_running_and_building_without_tools() {
    let app = Labless::new();
    let run = |extra: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_cfbk-emu"))
            .current_dir(app.0.path())
            .env("PATH", app.0.path())
            .args([
                "doctor",
                "--backend",
                "native",
                "--export-only",
                "--json",
                "--cache",
                "empty",
                "--offline",
            ])
            .args(extra)
            .output()
            .unwrap();
        let data: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(out.status.success(), data["ok"]);
        data["backends"]["native"].clone()
    };
    assert_eq!(run(&[])["run_ready"], true);
    let status = run(&["--build"]);
    assert_eq!(status["run_ready"], true);
    assert_eq!(status["build_ready"], false);
    assert_eq!(status["tools"]["rustc"], Value::Null);
    assert_eq!(run(&["--revision", "never-fetched"])["run_ready"], false);
    assert!(!app.0.path().join("empty").exists());
    assert!(app.0.path().read_dir().unwrap().next().is_none());
}
#[test]
fn a_build_never_requires_the_provisioning_file() {
    let app = Labless::new();
    fs::write(
        app.0.path().join("key.toml"),
        "version=1\n[fido]\npin={secret='fixture'}",
    )
    .unwrap();
    let row = app.ok(&[
        "build",
        "--profile",
        "key.toml",
        "--secrets",
        "missing.toml",
    ]);
    assert!(!row.to_string().contains("fixture"));
    app.fails(&["prepare", "copy", "--profile", "key.toml"], "fido.pin");
    fs::write(
        app.0.path().join("rev.toml"),
        "version=1\n[build]\nrevision='main'",
    )
    .unwrap();
    app.fails(
        &[
            "start",
            "--profile",
            "rev.toml",
            "--revision",
            "develop",
            "--export-only",
        ],
        "build.revision",
    );
    app.fails(
        &["start", "--backend", "both", "--export-only"],
        "choose native or picoem",
    );
    app.fails(
        &["start", "--build-id", "../elsewhere", "--export-only"],
        "SHA-256",
    );
    app.fails(
        &[
            "start",
            "--backend",
            "picoem",
            "--image",
            "missing.elf",
            "--profile",
            "rev.toml",
            "--export-only",
        ],
        "cannot select",
    );
}

#[test]
fn doctor_rejects_non_firmware_before_a_key_is_started() {
    let app = Labless::new();
    fs::write(app.0.path().join("bad.elf"), b"plain text").unwrap();
    let output = app.run(&[
        "doctor",
        "--json",
        "--backend",
        "picoem",
        "--export-only",
        "--image",
        "bad.elf",
    ]);
    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let result = &report["backends"]["picoem"];
    assert_eq!(result["artifact_ready"], false);
    assert!(
        result["issues"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("invalid firmware ELF")
    );
}

#[test]
#[cfg(unix)]
fn a_guided_repeat_checks_prerequisites_and_observes_without_sending_input() {
    let app = Labless::new();
    let first = app.ok(&[
        "start",
        "--name",
        "one",
        "--export-only",
        "--record",
        "reports",
    ]);
    app.ok(&["step", "--name", "one"]);
    app.ok(&["stop", "--name", "one"]);
    let path = first["record"].as_str().unwrap();
    let plan = app.ok(&[
        "reproduce",
        path,
        "--export-only",
        "--check-only",
        "--name",
        "one",
    ]);
    assert_eq!(plan["started"], false);
    assert_eq!(plan["steps"][0]["event"], "step");
    let start = ["reproduce", path, "--export-only", "--name", "one"];
    let follow = ["follow", path, "--name", "one", "--timeout", "1"];
    app.ok(&start);
    app.fails(&follow, "timeout waiting");
    app.ok(&["step", "--name", "one"]);
    assert_eq!(app.ok(&follow)["matched"], 1);
    app.ok(&["stop", "--name", "one"]);
    app.ok(&start);
    app.ok(&["restore", "--name", "one"]);
    app.fails(&follow, "observed");
}

#[test]
#[cfg(unix)]
fn offline_doctor_detects_an_empty_cargo_home_without_building_a_key() {
    let app = Labless::new();
    let out = Command::new(env!("CARGO_BIN_EXE_cfbk-emu"))
        .current_dir(app.0.path())
        .env("CARGO_HOME", app.0.path().join("cargo"))
        .args([
            "doctor",
            "--build",
            "--offline",
            "--export-only",
            "--json",
            "--backend",
            "native",
            "--cache",
            "device-cache",
            "--features",
            "strict-up",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let row: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        row["backends"]["native"]["dependencies"], "unavailable",
        "{row}"
    );
    assert!(!app.0.path().join("device-cache").exists());
}

#[cfg(unix)]
#[test]
fn failed_snapshot_copy_keeps_the_current_key_available() {
    let app = Labless::new();
    let scratch = app.0.path().join("scratch");
    fs::create_dir(&scratch).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_cfbk-emu"))
        .current_dir(app.0.path())
        .env("XDG_RUNTIME_DIR", app.0.path())
        .env("CFBK_EMU_HOME", app.0.path().join("lib"))
        .env("TMPDIR", &scratch)
        .args(["start", "--name", "one", "--export-only", "--offline"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let before: Value = serde_json::from_slice(&out.stdout).unwrap();
    let base = fs::read_dir(&scratch)
        .unwrap()
        .map(|p| p.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("cfbk-base-")
        })
        .unwrap();
    let invalid = base.join("picoem.store");
    fs::create_dir(&invalid).unwrap();
    app.fails(&["restore", "--name", "one"], "invalid snapshot file");
    fs::remove_dir(invalid).unwrap();
    let current = app.ok(&["status", "--name", "one"]);
    assert_eq!(current["session"], before["session"]);
    assert_eq!(current["export_port"], before["export_port"]);
    assert_eq!(current["listening"], true);
    app.ok(&["step", "--name", "one"]);
    app.ok(&["restore", "--name", "one"]);
    app.ok(&["stop", "--name", "one"]);
}

#[cfg(unix)]
fn display_request(app: &Labless, mut message: Value) -> Value {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    let status = app.ok(&["status", "--name", "one"]);
    let mut stream = UnixStream::connect(status["control"].as_str().unwrap()).unwrap();
    message["id"] = Value::from(1);
    message["v"] = Value::from(1);
    message["attachment"] = status["attachment"].clone();
    message["session"] = status["session"].clone();
    writeln!(stream, "{message}").unwrap();
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

#[test]
#[cfg(unix)]
fn display_contact_stays_pending_until_the_controller_reports_release() {
    let app = Labless::new();
    app.ok(&[
        "start",
        "--name",
        "one",
        "--board",
        "display",
        "--export-only",
    ]);
    let result = display_request(
        &app,
        serde_json::json!({"action":"press","duration":60000,"x":1,"y":1}),
    );
    assert_eq!(result["result"]["delivered"], true, "{result}");
    let pending = || app.ok(&["status", "--name", "one"])["touch_pending"].clone();
    assert_eq!(pending(), true);
    display_request(&app, serde_json::json!({"action":"release"}));
    let start = std::time::Instant::now();
    while pending() != false {
        assert!(start.elapsed().as_secs() < 5, "contact never lifted");
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

#[test]
#[cfg(unix)]
fn display_rejects_a_contact_for_a_previous_prompt() {
    let app = Labless::new();
    app.ok(&[
        "start",
        "--name",
        "one",
        "--board",
        "display",
        "--export-only",
    ]);
    let result = display_request(
        &app,
        serde_json::json!({"action":"press","duration":130,"x":1,"y":1,"request":"expired"}),
    );
    assert_eq!(result["error"]["code"], "stale", "{result}");
}

#[test]
#[cfg(unix)]
fn display_gui_refresh_does_not_invalidate_an_sdk_frame() {
    let app = Labless::new();
    app.ok(&[
        "start",
        "--name",
        "one",
        "--board",
        "display",
        "--export-only",
    ]);
    let read = |preview, offset, frame: &Value| {
        display_request(
            &app,
            serde_json::json!({"action":"frame","preview":preview,"offset":offset,"frame":frame}),
        )
    };
    let sdk = read(false, 0, &Value::Null);
    let gui = read(true, 0, &Value::Null);
    let id = &sdk["result"]["frame"];
    assert!(id.is_string());
    assert_ne!(id, &gui["result"]["frame"]);
    let part = read(false, 32768, id);
    assert_eq!(part["result"]["frame"], *id, "{}", part["error"]);
    assert_eq!(read(true, 32768, id)["error"]["code"], "stale");
}

#[test]
fn named_snapshot_outlives_the_device_and_clones_keep_independent_state() {
    let app = Labless::new();
    app.ok(&["create", "personal"]);
    app.ok(&["snapshot", "create", "personal", "registered"]);
    app.ok(&["delete", "personal", "--yes"]);
    let snap = app.ok(&["snapshot", "describe", "registered", "after enrollment"]);
    let renamed = app.ok(&["snapshot", "rename", "registered", "ready"]);
    assert_eq!(renamed["id"], snap["id"]);
    assert_eq!(renamed["description"], "after enrollment");
    assert_eq!(renamed["hashes"], snap["hashes"]);
    app.ok(&["create", "trial", "--snapshot", "ready"]);
    app.ok(&["clone", "trial", "second"]);
    app.fails(&["restore", "trial", "--snapshot", "ready"], "confirm");
    let restored = app.ok(&["restore", "trial", "--snapshot", "ready", "--yes"]);
    assert!(restored["backup"]["name"].is_string());
    app.ok(&["export", "ready", "--snapshot", "--output", "state.cfbk"]);
    app.ok(&["snapshot", "delete", "ready", "--yes"]);
    app.ok(&["import", "state.cfbk", "copy"]);
    let state = app.ok(&["snapshot", "show", "copy"]);
    let dir = app
        .0
        .path()
        .join("lib/snapshots")
        .join(state["id"].as_str().unwrap())
        .join(state["generation"].as_str().unwrap());
    std::fs::write(dir.join("native.store"), b"broken").unwrap();
    app.fails(&["create", "wrong", "--snapshot", "copy"], "integrity");
    assert_eq!(app.ok(&["list"]).as_array().unwrap().len(), 2);
}

#[test]
fn provisioning_reopens_led_slots_and_application_mask() {
    let app = Labless::new();
    let profile = r#"version = 1
[led]
brightness = 50
[otp]
slot1 = "3132333435363738393031323334353637383930"
[management]
enabled = ["fido","otp","piv"]
"#;
    std::fs::write(app.0.path().join("setup.toml"), profile).unwrap();
    app.ok(&["create", "one", "--profile", "setup.toml"]);
    std::fs::write(
        app.0.path().join("setup.toml"),
        profile.replace("50", "256"),
    )
    .unwrap();
    app.fails(&["profile", "validate", "setup.toml"], "brightness");
    fs::remove_file(app.0.path().join("setup.toml")).unwrap();
    for (mode, enabled) in [("isolated", true), ("", false)] {
        let mut cmd = app.command();
        cmd.env("CFBK_EMU_KEYBOARD", mode);
        let out = app.capture(cmd, &["start", "one", "--free-button", "--export-only"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let initial: Value = serde_json::from_slice(&out.stdout).unwrap();
        let live = app.ok(&["status", "one"]);
        app.ok(&["stop", "one"]);
        assert_eq!(initial["keyboard"], enabled);
        assert_eq!(live["keyboard"], enabled);
    }
}

#[test]
fn public_control_frames_and_leases() {
    use serde_json::json;
    use std::io::{BufRead, BufReader, Write};
    let app = Labless::new();
    let status = app.ok(&["start", "--name", "one", "--export-only", "--offline"]);
    let path = status["control"].as_str().unwrap();
    let send = |q: Value| {
        #[cfg(unix)]
        let mut stream = std::os::unix::net::UnixStream::connect(path).unwrap();
        #[cfg(windows)]
        let mut stream = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(fs::read_to_string(path).unwrap())
            .unwrap();
        writeln!(stream, "{q}").unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["v"], 1);
        assert!(reply.get("error").is_some() ^ reply.get("result").is_some());
        reply
    };
    let stale = send(json!({"v":2,"id":2,"action":"status"}));
    let fractional = send(json!({"v":1,"id":3.5,"action":"claim"}));
    let null = send(json!({"v":1,"id":4,"action":"claim","lease":null}));
    let cap = send(json!({"v":1,"id":5,"action":"capabilities","future":true}));
    let gap = send(json!({"v":1,"id":6,"action":"events","after":0,"session":"old"}));
    let first = send(json!({"v":1,"id":7,"action":"claim","client":"python"}));
    let busy = send(json!({"v":1,"id":8,"action":"claim","client":"gui"}));
    let view = send(json!({"v":1,"id":9,"action":"status"}));
    let reclaim = send(
        json!({"v":1,"id":10,"action":"take-control","session":status["session"],"attachment":status["attachment"]}),
    );
    let revoked = send(json!({"v":1,"id":11,"action":"claim","lease":first["result"]["lease"]}));
    let invalid = send(
        json!({"v":1,"id":12,"action":"events","after":0,"session":status["session"],"timeout":"oops"}),
    );
    let pause = send(json!({"v":1,"id":14,"action":"pause"}));
    let blocked = send(json!({"v":1,"id":15,"action":"pause"}));
    let expired = send(json!({"v":1,"id":16,"action":"resume","pause_id":0}));
    let current =
        send(json!({"v":1,"id":17,"action":"resume","pause_id":pause["result"]["pause_id"]}));
    let client_id = 1u64 << 52;
    let low = send(json!({"v":1,"id":21,"action":"pause","pause_id":client_id - 1}));
    let high = send(json!({"v":1,"id":22,"action":"pause","pause_id":client_id * 2}));
    let requested = send(json!({"v":1,"id":23,"action":"pause","pause_id":client_id}));
    let other = send(json!({"v":1,"id":24,"action":"resume","pause_id":client_id + 1}));
    let cancelled = send(json!({"v":1,"id":25,"action":"resume","pause_id":client_id}));
    let second = send(json!({"v":1,"id":18,"action":"claim"}));
    let late = send(
        json!({"v":1,"id":19,"action":"take-control","session":status["session"],
        "attachment":status["attachment"],"control_epoch":view["result"]["control_epoch"]}),
    );
    let release = send(json!({"v":1,"id":20,"action":"yield","lease":second["result"]["lease"]}));
    let done = send(json!({"v":1,"id":13,"action":"stop","session":status["session"]}));
    assert_eq!(done["result"]["process"], false);
    assert_eq!(stale["error"]["code"], "version");
    assert_eq!(fractional["error"]["code"], "invalid");
    assert_eq!(fractional["id"], Value::Null);
    assert_eq!(null["error"]["code"], "invalid");
    assert_eq!(cap["id"], 5);
    assert_eq!(cap["result"]["actions"], status["actions"]);
    assert_eq!(gap["error"]["code"], "gap");
    assert!(first["result"]["lease"].is_string());
    assert_eq!(busy["error"]["code"], "busy");
    assert_eq!(view["result"]["controller"], "python");
    assert!(view["result"].get("lease").is_none());
    assert_eq!(reclaim["result"]["controller"], Value::Null);
    assert_eq!(revoked["error"]["code"], "stale");
    assert_eq!(invalid["error"]["code"], "invalid");
    assert_eq!(pause["result"]["paused"], true);
    assert_eq!(blocked["error"]["code"], "busy");
    assert_eq!(expired["error"]["code"], "stale");
    assert_eq!(current["result"]["paused"], false);
    assert_eq!(low["error"]["code"], "invalid");
    assert_eq!(high["error"]["code"], "invalid");
    assert_eq!(requested["result"]["pause_id"], client_id);
    assert_eq!(other["error"]["code"], "stale");
    assert_eq!(cancelled["result"]["paused"], false);
    assert_eq!(late["error"]["code"], "stale");
    assert_eq!(release["result"]["controller"], Value::Null);
}

#[test]
fn portable_library_names_cannot_shadow_an_id_or_private_owner() {
    let app = Labless::new();
    for invalid in [
        "nul",
        "PrN",
        "COM1",
        "lpt9",
        "a/b",
        "a\\b",
        "abcdef0123456789abcdef0123456789",
    ] {
        app.fails(&["create", invalid], "use 1-32");
    }
    let entry = app.ok(&["create", "One"]);
    let id = entry["id"].as_str().unwrap();
    let live = app.ok(&["start", id, "--export-only"]);
    let status = app.ok(&["status", "oNe"]);
    app.fails(&["start", "--name", "ONE", "--export-only"], "saved key");
    app.fails(&["rename", id, "different"], "busy");
    let list = app.ok(&["list"]);
    assert_eq!(list[0]["state"], "exported");
    assert_eq!(list[0]["id"], id);
    assert_eq!(status["session"], live["session"]);
    app.ok(&["stop", "ONE"]);
    assert_eq!(app.ok(&["list"])[0]["state"], "stopped");
    app.ok(&["rename", id, "Two"]);
    let next = app.ok(&["create", "one"]);
    assert_ne!(next["id"], id);
    let next = app.ok(&["start", "one", "--export-only"]);
    let first = app.ok(&["start", "two", "--export-only"]);
    assert_eq!(app.ok(&["status", id])["session"], first["session"]);
    app.fails(&["status"], "expected one key");
    app.fails(
        &[
            "stop",
            "one",
            "--session",
            live["session"].as_str().unwrap(),
        ],
        "stale",
    );
    assert_eq!(app.ok(&["status", "one"])["session"], next["session"]);
    app.ok(&["stop", "two"]);
    app.ok(&["stop", "one"]);
    let private = app.ok(&["start", "--control", "private/key", "--export-only"]);
    assert_eq!(
        app.ok(&["status", "--control", "private/key"])["session"],
        private["session"]
    );
    assert!(
        app.ok(&["list"])
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["process"] == false)
    );
    app.ok(&["stop", "--control", "private/key"]);
}

#[test]
fn portable_temporary_instances_reserve_names_even_without_saved_devices() {
    let app = Labless::new();
    app.ok(&["start", "--name", "One", "--export-only"]);
    app.fails(
        &["start", "--name", "one", "--export-only"],
        "already in use",
    );
    app.fails(&["create", "ONE"], "active instance");
    app.ok(&["stop", "one"]);
}

#[test]
fn portable_live_snapshot_excludes_owner_state_and_reopens_a_clean_copy() {
    let app = Labless::new();
    let item = app.ok(&["create", "one"]);
    let before = app.ok(&["start", "one", "--export-only"]);
    let copied = app.run(&["snapshot", "create", "one", "registered"]);
    let after = app.ok(&["status", "one"]);
    app.ok(&["stop", "one"]);
    assert!(
        copied.status.success(),
        "{}",
        String::from_utf8_lossy(&copied.stderr)
    );
    let snap: Value = serde_json::from_slice(&copied.stdout).unwrap();
    assert_eq!(snap["source_id"], item["id"]);
    assert!(snap["hashes"].get(".cfbk-session").is_none());
    assert_eq!(before["session"], after["session"]);
    assert_eq!(after["listening"], true);
    assert_eq!(after["usb"], false);
    app.ok(&[
        "export",
        "registered",
        "--snapshot",
        "--output",
        "backup.zip",
    ]);
    let imported = app.ok(&["import", "backup.zip", "copy"]);
    assert_eq!(imported["hashes"], snap["hashes"]);
    app.ok(&["delete", "one", "--yes"]);
    let row = app.ok(&[
        "start",
        "--snapshot",
        "copy",
        "--name",
        "one",
        "--export-only",
    ]);
    app.ok(&["stop", "one"]);
    assert_eq!(row["interrupted"], false);
}

#[test]
fn portable_library_checks_manifest_and_flash_before_copying() {
    let app = Labless::new();
    let mut entry = app.ok(&["create", "one"]);
    let dir = app
        .0
        .path()
        .join("lib/devices")
        .join(entry["id"].as_str().unwrap());
    let meta = dir.join("entry.json");
    let original = fs::read(&meta).unwrap();
    entry["artifact"] = Value::String("0".repeat(64));
    fs::write(&meta, serde_json::to_vec(&entry).unwrap()).unwrap();
    app.fails(&["snapshot", "create", "one", "bad"], "identity");
    fs::write(meta, original).unwrap();
    fs::write(
        dir.join(entry["generation"].as_str().unwrap())
            .join("native.store"),
        b"broken",
    )
    .unwrap();
    app.fails(&["snapshot", "create", "one", "bad"], "flash");
    assert_eq!(app.ok(&["snapshot", "list"]), serde_json::json!([]));
}

#[cfg(unix)]
#[test]
fn a_saved_snapshot_survives_failure_to_restart_the_worker() {
    let app = Labless::new();
    let exe = app.0.path().join("owner");
    fs::copy(env!("CARGO_BIN_EXE_cfbk-emu"), &exe).unwrap();
    app.ok(&["create", "one"]);
    let mut launch = Command::new(&exe);
    launch
        .current_dir(app.0.path())
        .env("XDG_RUNTIME_DIR", app.0.path())
        .env("CFBK_EMU_HOME", app.0.path().join("lib"));
    let start = app.capture(launch, &["start", "one", "--export-only"]);
    assert!(
        start.status.success(),
        "{}",
        String::from_utf8_lossy(&start.stderr)
    );
    fs::remove_file(exe).unwrap();
    app.fails(&["snapshot", "create", "one", "good"], "restart failed");
    let status = app.ok(&["status", "one"]);
    assert_eq!(status["fault"], true);
    assert_eq!(status["state"], "fault");
    assert_eq!(app.ok(&["snapshot", "show", "good"])["name"], "good");
    app.ok(&["stop", "one"]);
    app.ok(&["create", "two", "--snapshot", "good"]);
}

#[test]
fn active_doctor_rejects_personal_state_and_external_exports() {
    let app = Labless::new();
    for opt in [
        "--export-only",
        "--build",
        "--auto",
        "--store state",
        "--profile user.toml",
        "--name personal",
        "--board display",
    ] {
        let mut args = vec!["doctor", "--usb"];
        args.extend(opt.split_whitespace());
        app.fails(&args, "cannot be used with");
    }
    assert!(!app.0.path().join("state").exists());
    assert!(!app.0.path().join("lib").exists());
}

#[cfg(target_os = "macos")]
#[test]
fn missing_mac_client_distinguishes_preflight_from_import() {
    let app = Labless::new();
    let mut cmd = app.command();
    cmd.env("CFBK_EMU_MACUSBIP", app.0.path().join("missing/USBIPMac"));
    let out = app.capture(cmd, &["doctor", "--usb", "--json"]);
    assert!(!out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["host"], false);
    assert_eq!(report["connection"]["ok"], false);
    assert_eq!(report["connection"]["phase"], "client");
    assert!(!report.to_string().contains("missing/USBIPMac"));
    assert_eq!(app.ok(&["list"]), serde_json::json!([]));
}

#[test]
fn damaged_build_can_be_removed_by_id_only_when_unused() {
    let app = Labless::new();
    let id = "b".repeat(64);
    let path = app.0.path().join("cache").join("builds").join(&id);
    let mut dirs = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dirs.mode(0o700);
    }
    dirs.recursive(true).create(&path).unwrap();
    let lease = fs::File::create(path.join("lease")).unwrap();
    fs::write(path.join("manifest.json"), b"{").unwrap();
    let clean = ["cache", "clean", &id, "--cache", "cache", "--apply"];
    lease.lock().unwrap();
    assert_eq!(app.ok(&clean)[0]["action"], "in-use");
    drop(lease);
    assert_eq!(app.ok(&clean[..5])[0]["action"], "would-remove");
    assert!(path.exists());
    assert_eq!(app.ok(&clean)[0]["action"], "removed");
    assert!(!path.exists());
}
