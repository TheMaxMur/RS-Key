// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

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

#[test]
fn history_keeps_presence_and_only_the_public_onboarding_screen() {
    let active = sample(&json!({"event":"waiting","request":"x"}), None, 1);
    let done = sample(&json!({"event":"confirmed"}), Some(&active), 2);
    assert_eq!(done["before"]["presence_indicator"], true);
    assert_eq!(done["after"]["presence_indicator"], false);
    let prompt = sample(&json!({"event":"prompt","purpose":"onboarding"}), None, 3);
    let hidden = sample(
        &json!({"event":"prompt","kind":"pin","purpose":"unlock",
        "screen":"private keypad", "frame":"secret text"}),
        Some(&prompt),
        4,
    );
    assert_eq!(hidden["before"]["screen"], "onboarding");
    assert!(hidden["after"]["screen"].is_null());
    assert!(!hidden.to_string().contains("keypad"));
    assert!(!hidden.to_string().contains("secret text"));
}

#[test]
fn closing_a_recording_during_a_prompt_keeps_the_observed_state() {
    let tmp = tempfile::tempdir().unwrap();
    let mut r = Recording::new(tmp.path(), "session", &json!({}), "usbip").unwrap();
    r.add(&json!({"event":"waiting","request":"a","usb":true}));
    r.add(&json!({"event":"prompt","request":"a","usb":true}));
    r.finish(true).unwrap();
    let data = load(tmp.path()).unwrap();
    assert_eq!(data["stats"]["open_requests"], 1);
    assert_eq!(data["stats"]["presence_ms"]["n"], 0);
    assert_eq!(data["events"][3]["before"]["waiting"], true);
    assert_eq!(data["events"][3]["after"]["usb"], true);
}

#[test]
fn deadline_misses_are_not_successful_reconnects() {
    let rows = [
        json!({"event":"connected","elapsed_ms":20}),
        json!({"event":"disconnected","elapsed_ms":6}),
        json!({"event":"cycle-ready","elapsed_ms":26,"iteration":1}),
        json!({"event":"cycle-timeout","elapsed_ms":72,"iteration":2}),
        json!({"event":"cycle-failed","elapsed_ms":2,"iteration":1}),
    ];
    let stats = summary(&rows);
    assert_eq!(stats["reconnect_ms"]["n"], 1);
    assert_eq!(stats["connect_ms"]["max"], 20);
    assert_eq!(stats["disconnect_ms"]["median"], 6);
    assert_eq!(stats["first_failure"]["event"], "cycle-timeout");
    assert_eq!(stats["first_failure"]["iteration"], 2);
}

#[test]
fn wait_times_skip_partial_intervals_and_count_paired_prompts_once() {
    let mut rows = vec![json!({"event":"confirmed","request":"old","ms":1})];
    for duration in 1..=20 {
        rows.push(json!({"event":"waiting","request":"r","ms":100*duration}));
        rows.push(json!({"event":"prompt","request":"r","ms":100*duration}));
        rows.push(json!({"event":"denied","request":"r","ms":101*duration}));
    }
    let stats = summary(&rows);
    assert_eq!(stats["unmatched_ends"], 1);
    assert_eq!(stats["open_requests"], 0);
    assert_eq!(
        stats["presence_ms"],
        json!({"median":10,"p95":19,"max":20,"n":20})
    );
}

#[test]
fn live_request_details_stay_out_of_checkpoints_and_final_archives() {
    use std::io::Read;

    let tmp = tempfile::tempdir().unwrap();
    let mut record =
        Recording::new(tmp.path(), "test", &json!({"backend":"native"}), "usbip").unwrap();
    let dir = record.directory.clone();
    record.add(&json!({"event":"usb-request","operation":"MakeCredential",
        "protocol":"CTAPHID","length":120,"rp_id":"private-site.example","raw":"private-hex",
        "pin":"private-pin","puk":"private-puk","slot1":"private-seed",
        "channel":"private-channel","header":"private-header","user":"private-user",
        "extensions":["private-extension"],"algorithms":["private-algorithm"]}));
    record.add(&json!({"event":"usb-response","request_seq":2,"origin_seq":1,"operation":"GetInfo",
        "protocol":"CCID","status_code":"9000","result":"Success","decoded":{"versions":["private-version"]},
        "raw":"private-reply","assembled":"private-assembled","channel":"private-channel"}));
    let verify = || {
        for name in ["index.html", "report.json"] {
            let text = fs::read_to_string(dir.join(name)).unwrap();
            assert!(!text.contains("private-"), "{name}");
            assert!(text.contains("MakeCredential"), "{name}");
            assert!(
                text.contains("request_seq") && text.contains("9000"),
                "{name}"
            );
        }
        let mut archive =
            zip::ZipArchive::new(fs::File::open(dir.join("trace.zip")).unwrap()).unwrap();
        assert_eq!(archive.len(), 3);
        for i in 0..archive.len() {
            let mut item = archive.by_index(i).unwrap();
            let mut content = String::new();
            item.read_to_string(&mut content).unwrap();
            assert!(!content.contains("private-"));
        }
    };
    record.save(false).unwrap();
    verify();
    record.finish(false).unwrap();
    verify();
    assert_eq!(load(&dir).unwrap()["complete"], false);
}

#[test]
fn the_attempt_and_control_state_survive_a_backend_failure() {
    let dir = tempfile::tempdir().unwrap();
    let mut record = Recording::new(dir.path(), "session", &json!({}), "usbip").unwrap();
    let path = record.directory.clone();
    record.add(&json!({"event":"step","step":1,"attempt":2}));
    record.add(
        &json!({"event":"control-claimed","controller":"python","control_epoch":3,"request":"q"}),
    );
    record.add(
        &json!({"event":"control-released","controller":null,"control_epoch":4,"request":"q"}),
    );
    record.add(&json!({"event":"backend-failed","fault":true,"request":"q"}));
    record.finish(false).unwrap();
    let report = load(&path).unwrap();
    assert_eq!(report["attempt"], 2);
    let events = &report["events"];
    assert_eq!(events[3]["before"]["controller"], "python");
    assert_eq!(events[3]["after"]["controller"], Value::Null);
    assert_eq!(events[3]["after"]["control_epoch"], 4);
    assert_eq!(events[4]["after"]["fault"], true);
    assert_eq!(events[4]["request"], "q");
    assert_eq!(report["complete"], false);
}

#[test]
fn usb_latency_separates_human_waits_and_incomplete_exchanges() {
    let stats = summary(&[
        json!({"event":"usb-request","seq":1}),
        json!({"event":"waiting","request":"x","ms":2}),
        json!({"event":"prompt","request":"x","ms":2}),
        json!({"event":"confirmed","request":"x","ms":80}),
        json!({"event":"usb-response","request_seq":1,"elapsed_us":90000}),
        json!({"event":"usb-request","seq":5}),
        json!({"event":"usb-response","request_seq":5,"elapsed_us":400}),
        json!({"event":"usb-response","request_seq":0,"elapsed_us":100}),
        json!({"event":"usb-request","seq":8}),
    ]);
    assert_eq!(stats["usb_service_us"]["max"], 400);
    assert_eq!(stats["usb_exchange_us"]["max"], 90000);
    assert_eq!(stats["usb_exchange_us"]["n"], 2);
    assert_eq!(stats["open_exchanges"], 1);
    assert_eq!(stats["unmatched_responses"], 1);
    assert_eq!(stats["presence_ms"]["max"], 78);
}
