// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use serde_json::Value;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum State {
    Starting,
    Ready,
    Waiting,
    Disconnected,
    Export,
    External,
    Stopped,
    Unavailable,
}
impl State {
    pub(super) fn from_status(s: &Value) -> Self {
        if s["process"] == false {
            Self::Stopped
        } else if s["fault"] == true {
            Self::Unavailable
        } else if s["waiting"] == true {
            Self::Waiting
        } else if s["ready"] == true {
            Self::Ready
        } else if s["host"] == false && s["usb"] == true {
            Self::External
        } else if s["host"] == false && s["listening"] == true {
            Self::Export
        } else if s["listening"] == true && s["usb"] == false {
            Self::Disconnected
        } else {
            Self::Starting
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Ready => "connected",
            Self::Waiting => "waiting",
            Self::Disconnected => "disconnected",
            Self::Export => "exported",
            Self::External => "external",
            Self::Stopped => "stopped",
            Self::Unavailable => "fault",
        }
    }
}
