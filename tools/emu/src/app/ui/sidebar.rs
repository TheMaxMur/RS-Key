// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use std::io::Write;

const SELECTION: &str = "selected-device";

pub(super) struct Discovery {
    pub paths: Vec<PathBuf>,
    pub saved: Result<Value>,
}

pub(super) fn discover() -> Result<Discovery> {
    Ok(Discovery {
        paths: endpoints()?,
        saved: library::commands::list(library::Kind::Device),
    })
}

pub(super) fn remember(root: &Path, id: &str) -> Result<()> {
    ensure!(library::object_id(id), "invalid device ID");
    store::private(root)?;
    let mut file = tempfile::NamedTempFile::new_in(root)?;
    file.write_all(id.as_bytes())?;
    file.persist(root.join(SELECTION))?;
    Ok(())
}

pub(super) fn previous(root: &Path) -> Option<String> {
    let path = root.join(SELECTION);
    let meta = path.symlink_metadata().ok()?;
    if !meta.is_file() || meta.len() != 32 {
        return None;
    }
    std::fs::read_to_string(path)
        .ok()
        .filter(|s| library::object_id(s))
}

pub(super) fn idle(row: &Value) -> (&'static str, egui::Color32) {
    if row["reserved"] == true {
        ("In use", SUB)
    } else if row["unavailable"] == true {
        State::Unavailable.caption()
    } else if row["interrupted"] == true {
        ("Interrupted", AMBER)
    } else {
        State::Stopped.caption()
    }
}

enum Selection {
    Live(PathBuf),
    Saved(String),
}

fn heading(ui: &mut Ui, title: &str, count: usize) {
    let r = inset(band(ui, 36.), 16.);
    label(ui, r, title, small(), SUB);
    right(ui, r, &count.to_string(), MUTED);
}

fn item(
    ui: &mut Ui,
    name: &str,
    details: &Value,
    state: (&str, egui::Color32),
    active: bool,
    id: &str,
) -> bool {
    let r = band(ui, 54.);
    let res = click(ui, r, id, name);
    selected(ui, r, &res, active);
    let sym =
        if details["panel"] == true || details["board"].as_str().is_some_and(|b| b != "default") {
            Icon::Display
        } else {
            Icon::Key
        };
    icon(
        ui,
        r.left_center() + vec2(26., 0.),
        sym,
        if details["waiting"] == true {
            AMBER
        } else {
            SUB
        },
    );
    let info = rest(r, 48.);
    label(ui, row(info, 7., 20.), name, body(), INK);
    let (label, color) = state;
    let caption = if details["backend"].is_string() {
        format!("{label}  ·  {}", backend(details))
    } else {
        label.to_owned()
    };
    badge(ui, row(info, 27., 20.), color, &caption);
    res.on_hover_text(format!("{name}\n{id}\n{caption}"))
        .clicked()
}

impl Desktop {
    pub(super) fn selected_id(&self) -> Option<&str> {
        match &self.page {
            Page::Key(p) => self.devices.get(p)?.status["device_id"].as_str(),
            Page::Library => self.library.selected_device(),
            _ => None,
        }
    }

    pub(super) fn update_saved(&mut self, rows: Value) {
        if let Some(id) = self.resume.take()
            && matches!(self.page, Page::New)
            && rows
                .as_array()
                .is_some_and(|items| items.iter().any(|r| r["id"] == id))
        {
            self.library.focus(id);
            self.page = Page::Library;
        }
        self.saved = rows;
    }

    fn live(&self, id: &str) -> Option<&Device> {
        self.devices
            .values()
            .find(|d| d.active() && d.status["device_id"] == id)
    }

    pub(super) fn key_list(&mut self, ui: &mut Ui) {
        let saved = self.saved.as_array().map(Vec::as_slice).unwrap_or_default();
        let mut chosen = None;
        heading(ui, "Saved keys", saved.len());
        for v in saved {
            let Some(id) = v["id"].as_str() else { continue };
            let live = self.live(id);
            let name = v["name"].as_str().unwrap_or_default();
            let state = live.map_or_else(|| idle(v), |d| d.state().caption());
            if item(ui, name, v, state, self.selected_id() == Some(id), id) {
                chosen = Some(match live {
                    Some(d) => Selection::Live(d.path.clone()),
                    None => Selection::Saved(id.to_owned()),
                });
            }
        }
        let other = self.devices.values().filter(|d| {
            (d.present || self.current(&d.path))
                && !saved.iter().any(|v| v["id"] == d.status["device_id"])
        });
        heading(ui, "Temporary keys", other.clone().count());
        for d in other {
            if item(
                ui,
                d.name(),
                &d.status,
                d.state().caption(),
                self.current(&d.path),
                &d.path.to_string_lossy(),
            ) {
                chosen = Some(Selection::Live(d.path.clone()));
            }
        }
        match chosen {
            Some(Selection::Live(path)) => self.select(path),
            Some(Selection::Saved(id)) => {
                self.library.focus(id);
                self.page = Page::Library;
            }
            None => {}
        }
    }
}

#[cfg(test)]
#[path = "sidebar_tests.rs"]
mod tests;
