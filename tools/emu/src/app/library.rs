// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use std::fs::{self, File};
use tempfile::NamedTempFile;

pub(super) mod archive;
pub(super) mod commands;
pub(super) use commands::{Operation, SnapArgs, snapshots};

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(super) enum Kind {
    Device,
    Snapshot,
    Profile,
}
impl Kind {
    fn folder(self) -> &'static str {
        match self {
            Self::Device => "devices",
            Self::Snapshot => "snapshots",
            Self::Profile => "profiles",
        }
    }
}

pub(super) fn root() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("CFBK_EMU_HOME") {
        ensure!(!dir.is_empty(), "empty CFBK_EMU_HOME");
        return Ok(std::path::absolute(dir)?);
    }
    #[cfg(target_os = "windows")]
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    #[cfg(target_os = "macos")]
    let base =
        std::env::var_os("HOME").map(|v| PathBuf::from(v).join("Library/Application Support"));
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|v| PathBuf::from(v).join(".local/share")));
    Ok(base.context("set CFBK_EMU_HOME")?.join("cfbk-emu"))
}

pub(super) fn valid(name: &str) -> bool {
    // Even with a socket extension, DOS device names do not identify files.
    let upper = name.to_ascii_uppercase();
    let reserved = matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || matches!(
            upper.as_bytes(),
            [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9']
        );
    !reserved
        && !object_id(name)
        && (1..=32).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
pub(super) fn object_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn pinned(build: &str) -> Result<bool> {
    if !root()?.is_dir() {
        return Ok(false);
    }
    let c = Catalog::open()?;
    for kind in [Kind::Device, Kind::Snapshot] {
        if c.entries(kind)?.iter().any(|e| e.info["build_id"] == build) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) struct Catalog {
    path: PathBuf,
    _guard: File,
}
pub(super) struct Entry {
    pub dir: PathBuf,
    pub info: Value,
}
impl Entry {
    pub fn name(&self) -> &str {
        self.info["name"].as_str().unwrap_or_default()
    }
    fn state(&self) -> Result<PathBuf> {
        let generation = self.info["generation"]
            .as_str()
            .filter(|s| object_id(s))
            .context("invalid state generation")?;
        let path = self.dir.join(generation);
        ensure!(path.symlink_metadata()?.is_dir(), "invalid state directory");
        Ok(path)
    }
    fn save(&self) -> Result<()> {
        let mut f = NamedTempFile::new_in(&self.dir)?;
        serde_json::to_writer(&mut f, &self.info)?;
        f.as_file().sync_all()?;
        f.persist(self.dir.join("entry.json"))?;
        Ok(())
    }
    fn availability(&self) -> Result<(bool, bool)> {
        let guard = File::open(self.dir.join("active"))?;
        match guard.try_lock_shared() {
            Ok(()) => Ok((false, store::marked(&self.state()?)?)),
            Err(std::fs::TryLockError::WouldBlock) => Ok((true, false)),
            Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }
    fn idle(&self) -> Result<File> {
        let f = File::options()
            .read(true)
            .write(true)
            .open(self.dir.join("active"))?;
        f.try_lock()
            .context("busy: device already started, use attach or stop it first")?;
        Ok(f)
    }
    fn verify(&self) -> Result<PathBuf> {
        let state = self.state()?;
        if self.info["kind"] == "snapshots" {
            ensure!(
                self.info["hashes"] == hashes(&state)?,
                "snapshot integrity check failed"
            );
        }
        let (backend, meta) = validate_state(&state)?;
        ensure!(
            self.info["backend"] == backend
                && self.info["artifact"] == meta["artifacts"][backend]
                && ["board", "build_id", "revision", "features"]
                    .iter()
                    .all(|k| self.info[*k] == meta[*k]),
            "library identity does not match stored build"
        );
        Ok(state)
    }
}
fn validate_state(path: &Path) -> Result<(&'static str, Value)> {
    let meta = store::read(&path.join(".build.json"))?;
    let size = |name: &str| -> Result<Option<u64>> {
        match path.join(name).symlink_metadata() {
            Ok(m) if m.is_file() => Ok(Some(m.len())),
            Ok(_) => bail!("invalid state file"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    };
    let backend = match (
        size("native.store")?,
        size("picoem.store")?,
        size("picoem.store.otp")?,
    ) {
        (Some(_), None, None) => {
            crate::store::check_image(&path.join("native.store"))?;
            "native"
        }
        (None, Some(bytes), Some(otp)) if crate::image::valid_store_size(bytes, otp) => "picoem",
        _ => bail!("incomplete or inconsistent flash and OTP state"),
    };
    ensure!(
        meta["artifacts"][backend]
            .as_str()
            .is_some_and(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())),
        "missing build identity"
    );
    Ok((backend, meta))
}

fn hashes(path: &Path) -> Result<Value> {
    let mut out = json!({});
    for item in fs::read_dir(path)? {
        let item = item?;
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid filename"))?;
        ensure!(item.file_type()?.is_file(), "unexpected state entry");
        if !matches!(name.as_str(), store::LOCK | store::SESSION) {
            out[name] = json!(profile::digest(item.path())?);
        }
    }
    Ok(out)
}

impl Catalog {
    pub fn open() -> Result<Self> {
        Self::at(root()?)
    }
    fn at(path: PathBuf) -> Result<Self> {
        #[cfg(windows)]
        store::windows::library(&path)?;
        store::private(&path)?;
        let f = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.join("catalog.lock"))?;
        f.lock()?;
        Ok(Self { path, _guard: f })
    }
    pub fn entries(&self, kind: Kind) -> Result<Vec<Entry>> {
        let dir = self.path.join(kind.folder());
        if !dir.try_exists()? {
            return Ok(vec![]);
        }
        store::private(&dir)?;
        let mut entries = vec![];
        let mut names = std::collections::BTreeSet::new();
        for item in fs::read_dir(dir)? {
            let item = item?;
            let key = item.file_name();
            let Some(name) = key.to_str().filter(|s| object_id(s)) else {
                continue;
            };
            ensure!(item.file_type()?.is_dir(), "invalid library directory");
            let info = store::read(&item.path().join("entry.json"))?;
            ensure!(
                info["format"] == 1
                    && info["id"] == name
                    && info["kind"] == kind.folder()
                    && info["name"].as_str().is_some_and(valid),
                "invalid catalog entry"
            );
            let display = info["name"].as_str().context("missing name")?;
            ensure!(
                names.insert(display.to_ascii_lowercase()),
                "ambiguous library name"
            );
            entries.push(Entry {
                dir: item.path(),
                info,
            });
        }
        entries.sort_by(|a, b| a.name().cmp(b.name()));
        Ok(entries)
    }
    pub fn find(&self, kind: Kind, name: &str) -> Result<Entry> {
        self.entries(kind)?
            .into_iter()
            .find(|e| e.name().eq_ignore_ascii_case(name) || e.info["id"] == name)
            .context("not found: unknown library name or ID")
    }
    pub(super) fn available(&self, kind: Kind, name: &str) -> Result<()> {
        ensure!(
            valid(name),
            "use 1-32 letters, digits, hyphens or underscores, starting with a letter or digit, excluding object IDs and reserved Windows names"
        );
        ensure!(
            !self
                .entries(kind)?
                .iter()
                .any(|e| e.name().eq_ignore_ascii_case(name)),
            "name already exists"
        );
        if kind == Kind::Device {
            ensure!(
                !endpoints()?.iter().any(|path| path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case(name))),
                "active instance uses this name"
            );
        }
        Ok(())
    }
    fn publish(
        &self,
        kind: Kind,
        name: &str,
        source: Option<&Value>,
        stage: tempfile::TempDir,
        generation: &str,
    ) -> Result<Value> {
        self.available(kind, name)?;
        let key = id()?;
        let dir = self.path.join(kind.folder());
        store::private(&dir)?;
        let mut info = json!({"format":1,"id":key,"name":name,"kind":kind.folder(),"created":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs()});
        if let Some(src) = source {
            info["source_id"] = src["id"].clone();
            info["shared_identity"] = json!(true);
        }
        if kind != Kind::Profile {
            let path = stage.path().join(generation);
            let (backend, meta) = validate_state(&path)?;
            for field in ["board", "build_id", "revision", "features"] {
                info[field] = meta[field].clone()
            }
            info["backend"] = json!(backend);
            info["artifact"] = meta["artifacts"][backend].clone();
            info["generation"] = json!(generation);
            if kind == Kind::Snapshot {
                info["hashes"] = hashes(&path)?;
            }
        }
        File::create_new(stage.path().join("active"))?;
        let entry = Entry {
            dir: stage.path().to_owned(),
            info,
        };
        entry.save()?;
        fs::rename(stage.path(), dir.join(key))?;
        Ok(entry.info)
    }
    pub(super) fn copy(
        &self,
        kind: Kind,
        name: &str,
        src: &Path,
        from: Option<&Value>,
    ) -> Result<Value> {
        let tmp = store::temporary().tempdir_in(&self.path)?;
        let generation = id()?;
        store::snapshot(src, &tmp.path().join(&generation), &Default::default())?;
        self.publish(kind, name, from, tmp, &generation)
    }
    pub fn duplicate(&self, source: Kind, which: &str, dest: Kind, name: &str) -> Result<Value> {
        let src = self.find(source, which)?;
        let _idle = src.idle()?;
        self.copy(dest, name, &src.verify()?, Some(&src.info))
    }
    pub fn restore(&self, device: &str, snapshot: &str) -> Result<Value> {
        let mut target = self.find(Kind::Device, device)?;
        let _idle = target.idle()?;
        let snap = self.find(Kind::Snapshot, snapshot)?;
        let state = snap.verify()?;
        for key in ["backend", "board", "features", "artifact", "build_id"] {
            ensure!(target.info[key] == snap.info[key], "incompatible {key}");
        }
        let old = target.verify()?;
        let generation = id()?;
        let next = target.dir.join(&generation);
        store::snapshot(&state, &next, &Default::default())?;
        let staged = (|| -> Result<Value> {
            ensure!(
                snap.info["hashes"] == hashes(&next)?,
                "copy verification failed"
            );
            let backup = self.copy(
                Kind::Snapshot,
                &format!("before-{}", &generation[..20]),
                &old,
                Some(&target.info),
            )?;
            target.info["generation"] = json!(generation);
            target.save()?;
            Ok(backup)
        })();
        let backup = match staged {
            Ok(v) => v,
            Err(e) => {
                fs::remove_dir_all(next)?;
                return Err(e);
            }
        };
        // Keep the old generation until the new manifest is durable.
        #[cfg(unix)]
        let durable = File::open(&target.dir).and_then(|f| f.sync_all()).is_ok();
        #[cfg(windows)]
        let durable = true;
        let cleaned = durable && fs::remove_dir_all(old).is_ok();
        Ok(json!({"device":target.info,"backup":backup,"cleanup_pending":!cleaned}))
    }
    pub fn describe(&self, which: &str, description: &str) -> Result<Value> {
        ensure!(
            description.len() <= 512 && !description.chars().any(char::is_control),
            "use a single line of up to 512 bytes"
        );
        let mut entry = self.find(Kind::Snapshot, which)?;
        entry.info["description"] = json!(description);
        entry.save()?;
        Ok(entry.info)
    }
    pub fn rename(&self, kind: Kind, which: &str, name: &str) -> Result<Value> {
        let mut entry = self.find(kind, which)?;
        let _idle = entry.idle()?;
        self.available(kind, name)?;
        entry.info["name"] = json!(name);
        entry.save()?;
        Ok(entry.info)
    }
    pub fn remove_entry(&self, kind: Kind, which: &str) -> Result<Value> {
        let entry = self.find(kind, which)?;
        let guard = entry.idle()?;
        let trash = self.path.join(format!(".removed-{}", id()?));
        drop(guard);
        fs::rename(&entry.dir, &trash)?;
        fs::remove_dir_all(trash)?;
        Ok(entry.info)
    }
}

pub(super) fn save_running(device: &str, name: &str, state: &Path) -> Result<Value> {
    let c = Catalog::open()?;
    let src = c.find(Kind::Device, device)?;
    ensure!(src.verify()? == state, "stale: device changed");
    let tmp = store::temporary().tempdir_in(&c.path)?;
    let generation = id()?;
    let path = tmp.path().join(&generation);
    store::private(&path)?;
    store::copy_state(state, &path)?;
    File::create_new(path.join(store::LOCK))?;
    ensure!(hashes(&path)? == hashes(state)?, "snapshot copy incomplete");
    c.publish(Kind::Snapshot, name, Some(&src.info), tmp, &generation)
}
pub(super) fn create(name: &str, mut key: NewKey) -> Result<Value> {
    ensure!(
        key.device.is_none()
            && key.store.is_none()
            && key.target.control.is_none()
            && key.target.name.is_none(),
        "create owns its name and storage"
    );
    if let Some(s) = key.snapshot.as_deref() {
        check_selection(&key)?;
        return Catalog::open()?.duplicate(Kind::Snapshot, s, Kind::Device, name);
    }
    let cat = Catalog::open()?;
    cat.available(Kind::Device, name)?;
    let stage = store::temporary().tempdir_in(&cat.path)?;
    drop(cat);
    let generation = id()?;
    let state = stage.path().join(&generation);
    key.store = Some(state);
    key.export_only = true;
    key.usbredir = None;
    key.wait_pcsc = false;
    control::initialize(key)?;
    Catalog::open()?.publish(Kind::Device, name, None, stage, &generation)
}

fn check_selection(key: &NewKey) -> Result<()> {
    ensure!(
        key.profile.is_none()
            && key.secrets.is_none()
            && key.restore.is_none()
            && key.store.is_none()
            && key.features.is_none()
            && key.revision.is_none()
            && key.board.is_none()
            && key.build_id.is_none()
            && key.image.is_none(),
        "saved state already specifies its build and configuration"
    );
    Ok(())
}

pub(super) fn select(key: &mut NewKey) -> Result<Option<File>> {
    let (kind, which) = match (&key.device, &key.snapshot) {
        (Some(d), None) => (Kind::Device, d),
        (None, Some(s)) => (Kind::Snapshot, s),
        (None, None) => return Ok(None),
        _ => bail!("choose a device or snapshot"),
    };
    check_selection(key)?;
    let cat = Catalog::open()?;
    let e = cat.find(kind, which)?;
    let guard = if kind == Kind::Device {
        e.idle()?
    } else {
        let f = File::open(e.dir.join("active"))?;
        f.try_lock_shared()?;
        f
    };
    key.backend = if e.info["backend"] == "picoem" {
        Backend::Picoem
    } else {
        Backend::Native
    };
    let path = e.verify()?;
    if kind == Kind::Device {
        key.device = e.info["id"].as_str().map(str::to_owned);
        if key.target.control.is_none() {
            key.target.name = Some(e.name().into());
        }
        key.store = Some(path);
    } else {
        key.restore = Some(path);
    }
    Ok(Some(guard))
}
