// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! The four pages that share the status bar and bottom navigation.

use super::*;
use crate::scene::{FrameTarget, Scene, SceneError, enclosing_rect};

/// Geometry of a presented root page. Discard this after any other paint.
#[derive(Debug, PartialEq, Eq)]
pub struct TabState {
    pub(crate) active: NavTab,
    body: Rect,
}

/// A root page. Passkey rows are borrowed only while recording the frame.
#[derive(Clone, Copy)]
pub enum TabView<'a> {
    Home(&'a HomeView),
    Passkeys {
        rows: &'a [RpRow],
        page: u16,
        total: u16,
    },
    Apps(&'a AppsView),
    Settings {
        version: u16,
    },
}

impl TabView<'_> {
    /// Reuse the status bar only on a direct switch between two known pages.
    pub fn present(self, panel: &mut impl FrameTarget, previous: Option<TabState>) -> TabState {
        let mut scene = Scene::default();
        scene.clear(BG).expect("empty scene");
        let active = self
            .body(&mut scene)
            .expect("retained tab capacity exceeded");
        let (body, end) = scene.content_bounds();
        if let Some(old) = previous {
            // Restore the old footprint too, including rows that disappeared.
            // Navigation glyphs and captions overwrite their own opaque pixels.
            if old.active != active {
                nav_items(&mut scene, Some(old.active), active)
                    .expect("retained navigation capacity exceeded");
            }
            scene.present_damage(panel, Some((enclosing_rect(body, old.body), end)));
        } else {
            status_bar(&mut scene)
                .and_then(|()| render_nav(&mut scene, active))
                .expect("retained navigation capacity exceeded");
            scene.present(panel);
        }
        TabState { active, body }
    }

    fn body(self, t: &mut Scene) -> Result<NavTab, SceneError> {
        let active = match self {
            Self::Home(v) => {
                home::home_body(t, v)?;
                NavTab::Home
            }
            Self::Passkeys { rows, page, total } => {
                passkeys::list_body(t, rows, page, total)?;
                NavTab::Passkeys
            }
            Self::Apps(v) => {
                applets::apps_body(t, v)?;
                NavTab::Apps
            }
            Self::Settings { version } => {
                settings::root_body(t, version)?;
                NavTab::Settings
            }
        };
        Ok(active)
    }
}
