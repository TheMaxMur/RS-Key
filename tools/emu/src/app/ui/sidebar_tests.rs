// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

const ID: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn restores_the_same_saved_id_after_a_rename_without_starting_it() {
    let dir = store::temporary().tempdir().unwrap();
    remember(dir.path(), ID).unwrap();
    let mut desk = Desktop {
        resume: previous(dir.path()),
        ..Default::default()
    };
    desk.update_saved(json!([{"id":ID,"name":"renamed"}]));
    assert_eq!(desk.selected_id(), Some(ID));
    assert!(matches!(desk.page, Page::Library));
    assert!(desk.devices.is_empty());

    let mut replaced = Desktop {
        resume: previous(dir.path()),
        ..Default::default()
    };
    replaced.update_saved(json!([{"id":"different","name":"renamed"}]));
    assert!(matches!(replaced.page, Page::New));
    assert!(replaced.selected_id().is_none());
    assert!(remember(dir.path(), "renamed").is_err());
    assert_eq!(previous(dir.path()).as_deref(), Some(ID));
}

#[test]
fn live_session_is_matched_by_device_id_not_display_name() {
    let mut desk = Desktop::default();
    let path = PathBuf::from("device.sock");
    desk.select(path.clone());
    desk.devices.get_mut(&path).unwrap().status = json!({"name":"same","process":true});
    assert!(desk.live(ID).is_none());
    desk.devices.get_mut(&path).unwrap().status["device_id"] = json!(ID);
    assert_eq!(desk.live(ID).unwrap().path, path);
    desk.devices.get_mut(&path).unwrap().status["process"] = json!(false);
    assert!(desk.live(ID).is_none());
}
