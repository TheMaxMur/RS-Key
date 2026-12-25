// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
fn edges_cannot_match_presence_replies() {
    assert_eq!(edge("button down"), Some(Edge::Down));
    assert_eq!(edge("button up"), Some(Edge::Up));
    assert_eq!(edge("button cancel"), Some(Edge::Cancel));
    for line in ["", "touch 1", "deny 2", "button", "button up 3"] {
        assert_eq!(edge(line), None);
    }
}

#[test]
fn closing_the_input_cancels_the_wait() {
    let (_, lines) = std::sync::mpsc::channel();
    assert_eq!(
        wait(
            &mut ButtonWait::new(),
            &Signals::default(),
            &lines,
            &Arbiter::new()
        ),
        Ok(Outcome::Cancelled)
    );
}
