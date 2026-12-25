// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
fn reply_already_queued_when_owner_closes() {
    let (mut client, mut owner) = Stream::pair().unwrap();
    send_request(&mut client, &json!({"action":"status"})).unwrap();
    assert_eq!(
        client.read_timeout().unwrap(),
        Some(Duration::from_secs(420))
    );
    frame(&mut owner).unwrap();
    let expected = json!({"v":1,"id":1,"result":{"ready":true}});
    write(&mut owner, &expected).unwrap();
    drop(owner);
    assert_eq!(frame(&mut client).unwrap(), expected);
}
