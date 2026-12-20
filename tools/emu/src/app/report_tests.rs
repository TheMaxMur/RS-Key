// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[test]
fn overflow_preserves_the_final_state_without_saving_raw_input() {
    let tmp = tempfile::tempdir().unwrap();
    let mut record =
        Recording::new(tmp.path(), "device", &json!({"backend":"native"}), "usbip").unwrap();
    let dir = record.directory.clone();
    for index in 0..MAX + 1 {
        record.add(
            &json!({"event":"input","seq":index,"pin":"private-value","frame":"private-frame"}),
        );
    }
    record.finish(true).unwrap();
    let data = load(&dir.join("trace.zip")).unwrap();
    assert_eq!(data["truncated"], true);
    assert_eq!(data["events"][MAX - 1]["event"], "stopped");
    assert_eq!(data, load(&dir).unwrap());
    for name in ["index.html", "report.json"] {
        assert!(
            !fs::read_to_string(dir.join(name))
                .unwrap()
                .contains("private-")
        );
    }
}
#[test]
fn partial_history_and_forward_compatible_extensions_are_readable() {
    let tmp = tempfile::tempdir().unwrap();
    let mut r =
        Recording::new(tmp.path(), "session", &json!({"backend":"native"}), "usbip").unwrap();
    r.data["future"] = json!(true);
    r.add(&json!({"event":"connected","attachment":1,"usb":true}));
    let directory = r.directory.clone();
    r.finish(false).unwrap();
    let data = load(&directory).unwrap();
    assert_eq!(data["complete"], false);
    assert_eq!(data["events"][1]["before"]["usb"], false);
    assert_eq!(data["events"][1]["after"]["usb"], true);
    assert_eq!(data["events"][2]["event"], "lost");
    let broken = directory.join("trace.zip");
    fs::write(&broken, b"truncated").unwrap();
    assert!(load(&broken).is_err());
}
