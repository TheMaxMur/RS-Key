// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Content-addressed device artifacts. Starts never execute a compiler.
use super::*;
use std::fs::File;
use std::io::Write;

pub(in crate::app) type Features = std::collections::BTreeMap<String, Vec<String>>;

pub(in crate::app) fn bundled() -> Result<&'static Features> {
    use std::sync::LazyLock;
    static FEATURES: LazyLock<Result<Features>> = LazyLock::new(|| {
        available(
            &toml::from_str(include_str!("../../../native/Cargo.toml"))?,
            &toml::from_str(include_str!("../../../../../firmware/Cargo.toml"))?,
            &toml::from_str(include_str!("../../../../../crates/cfbk-fido/Cargo.toml"))?,
        )
    });
    FEATURES.as_ref().map_err(|e| anyhow::anyhow!("{e}"))
}

pub(super) fn checkout(root: &Path, backend: Backend) -> Result<Features> {
    let read = |name: &str| -> Result<toml::Table> {
        Ok(toml::from_str(&fs::read_to_string(root.join(name))?)?)
    };
    let firmware = read("firmware/Cargo.toml").context("missing firmware manifest")?;
    let fido = read("crates/cfbk-fido/Cargo.toml").context("missing FIDO manifest")?;
    let worker = "tools/emu/native/Cargo.toml";
    if root.join(worker).try_exists()? {
        return available(&read(worker)?, &firmware, &fido);
    }
    ensure!(
        backend == Backend::Picoem,
        "this revision has no Native worker ({worker})"
    );
    ensure!(
        root.join("firmware/trustzone/nonsecure/Cargo.toml")
            .is_file(),
        "Picoem requires the TrustZone firmware-ns target"
    );
    // Older releases have no worker manifest to exclude bench and hardware
    // switches. Limit names to user features, resolving edges in that release.
    let public = bundled()?;
    let mut features = available(&firmware, &firmware, &fido)?;
    features.retain(|name, deps| {
        public.contains_key(name) && deps.iter().all(|dep| public.contains_key(dep))
    });
    Ok(features)
}

fn available(emu: &toml::Table, firmware: &toml::Table, fido: &toml::Table) -> Result<Features> {
    let names = emu
        .get("features")
        .and_then(toml::Value::as_table)
        .context("missing device features")?;
    Ok(names
        .keys()
        .filter_map(|name| {
            let deps = closure(std::slice::from_ref(name), emu, firmware, fido).ok()?;
            Some((name.clone(), deps))
        })
        .collect())
}

pub(in crate::app) fn expand(map: &Features, flags: &[String]) -> Result<Vec<String>> {
    let mut enabled = Vec::new();
    for flag in flags {
        enabled.extend_from_slice(map.get(flag).context("unsupported device feature")?);
    }
    enabled.sort();
    enabled.dedup();
    Ok(enabled)
}

pub(super) fn recorded(manifest: &Value) -> Result<Features> {
    match manifest.get("feature_map") {
        Some(map) => Ok(serde_json::from_value(map.clone())?),
        None => Ok(bundled()?.clone()),
    }
}

pub(in crate::app) fn effective(features: &[String]) -> Result<Vec<String>> {
    expand(bundled()?, features)
}
fn closure(
    features: &[String],
    emu: &toml::Table,
    firmware: &toml::Table,
    fido: &toml::Table,
) -> Result<Vec<String>> {
    let mut enabled = features.to_vec();
    let mut i = 0;
    while i < enabled.len() {
        let name = enabled[i].clone();
        ensure!(
            emu.get("features").and_then(|v| v.get(&name)).is_some()
                && firmware
                    .get("features")
                    .and_then(|v| v.get(&name))
                    .is_some(),
            "unsupported device feature"
        );
        if let Some(deps) = fido
            .get("features")
            .and_then(|v| v.get(&name))
            .and_then(toml::Value::as_array)
        {
            for dep in deps.iter().filter_map(toml::Value::as_str) {
                if fido["features"].get(dep).is_some() && !enabled.iter().any(|s| s == dep) {
                    enabled.push(dep.to_owned());
                }
            }
        }
        i += 1;
    }
    enabled.sort();
    enabled.dedup();
    Ok(enabled)
}

pub(super) fn cache_dir(args: &NewKey) -> Result<PathBuf> {
    if let Some(path) = &args.cache {
        return Ok(std::path::absolute(path)?);
    }
    default_dir()
}
fn default_dir() -> Result<PathBuf> {
    let home = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|v| PathBuf::from(v).join(".cache")))
        .context("provide a private --cache directory")?;
    Ok(home.join("cfbk-emu"))
}

fn hash(v: &Value) -> String {
    format!("{:x}", Sha256::digest(v.to_string()))
}
pub(super) fn validate_id(id: &str) -> Result<()> {
    ensure!(
        id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected a full SHA-256 build id"
    );
    Ok(())
}
pub struct Artifact {
    pub path: PathBuf,
    pub manifest: Value,
    pub lock: File,
}
fn artifact_name() -> &'static str {
    if cfg!(windows) {
        "artifact.exe"
    } else {
        "artifact"
    }
}
fn checked(dir: &Path) -> Result<Artifact> {
    let id = dir
        .file_name()
        .and_then(|v| v.to_str())
        .context("invalid cache entry")?;
    validate_id(id)?;
    ensure!(dir.symlink_metadata()?.is_dir(), "missing build {id}");
    store::private(dir)?;
    let lock = File::open(dir.join("lease"))?;
    lock.try_lock_shared()
        .context("cache entry being removed")?;
    let manifest = store::read(&dir.join("manifest.json"))?;
    let path = dir.join(artifact_name());
    ensure!(
        manifest["build_id"] == id
            && hash(&manifest["plan"]) == id
            && hash(&manifest) == fs::read_to_string(dir.join("checksum"))?
            && path.symlink_metadata()?.is_file()
            && manifest["sha256"] == digest(&path)?,
        "invalid cached artifact {id}"
    );
    Ok(Artifact {
        path,
        manifest,
        lock,
    })
}
pub(super) fn by_id(args: &NewKey, id: &str) -> Result<Artifact> {
    validate_id(id)?;
    let root = cache_dir(args)?;
    let path = root.join("builds").join(id);
    if path.exists() {
        store::private(&root)?;
        store::private(&root.join("builds"))?;
    }
    ensure!(
        path.exists(),
        "missing exact build {id}, prepare it with cfbk-emu build"
    );
    checked(&path)
}
fn entries(root: &Path) -> Result<Vec<PathBuf>> {
    let dir = root.join("builds");
    if !dir.exists() {
        return Ok(vec![]);
    }
    store::private(root)?;
    store::private(&dir)?;
    let mut list = vec![];
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        if p.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|id| validate_id(id).is_ok())
        {
            list.push(p);
        }
    }
    list.sort();
    Ok(list)
}
fn reference(root: &Path, rev: &str) -> PathBuf {
    root.join("sources").join(hash(&json!(rev)))
}
fn previous(root: &Path, rev: &str, plan: &Value) -> PathBuf {
    root.join("sources")
        .join(hash(&json!([rev, plan["revision"], plan["source_hash"]])))
}

pub(super) fn pinned_revision(args: &NewKey, rev: &str, plan: &Value) -> Result<Value> {
    let path = previous(&cache_dir(args)?, rev, plan);
    if path.try_exists()? {
        let saved = store::read(&path)?;
        ensure!(
            saved["requested"] == rev
                && saved["revision"] == plan["revision"]
                && saved["source_hash"] == plan["source_hash"],
            "invalid revision history"
        );
        return Ok(saved["revision"].clone());
    }
    Ok(source_reference(args, rev)?["revision"].clone())
}

pub(super) fn commit_id(rev: &str) -> bool {
    rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn source_reference(args: &NewKey, rev: &str) -> Result<Value> {
    let canonical = if commit_id(rev) {
        rev.to_ascii_lowercase()
    } else {
        rev.to_owned()
    };
    let rev = canonical.as_str();
    let info = store::read(&reference(&cache_dir(args)?, rev))
        .context("revision missing offline, run cfbk-emu build --revision first")?;
    ensure!(
        info["requested"] == rev && (!commit_id(rev) || info["revision"] == rev),
        "invalid source reference"
    );
    Ok(info)
}
pub(super) fn find(
    args: &NewKey,
    board: &str,
    features: &[String],
    requested: Option<&str>,
) -> Result<Artifact> {
    let root = cache_dir(args)?;
    let mut found = vec![];
    let latest = requested.map(|s| source_reference(args, s)).transpose()?;
    for entry in entries(&root)? {
        let m = store::read(&entry.join("manifest.json"))?;
        let p = &m["plan"];
        if p["backend"] != args.backend.name()
            || p["board"] != board
            || p["target"] != compiler::target(args.backend)
            || expand(&recorded(&m)?, features)
                .ok()
                .is_none_or(|enabled| p["enabled"] != json!(enabled))
        {
            continue;
        }
        if let Some(ref r) = latest {
            if p["revision"] != r["revision"] || p["source_hash"] != r["source_hash"] {
                continue;
            }
        } else if p["source_hash"] != source::BUILTIN {
            continue;
        }
        found.push(entry);
    }
    ensure!(
        !found.is_empty(),
        "offline build not found, use cfbk-emu build --backend {} with the same profile or --build-id",
        args.backend.name()
    );
    ensure!(
        found.len() == 1,
        "multiple builds, use cfbk-emu cache list and select --build-id"
    );
    checked(&found.remove(0))
}
fn build_lock(dir: &Path, id: &str) -> Result<File> {
    Ok(File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(format!("{id}.lock")))?)
}
pub(super) fn compile(
    args: &NewKey,
    board: &str,
    features: &[String],
    src: &source::Sources,
) -> Result<Artifact> {
    let root = cache_dir(args)?;
    let builds = root.join("builds");
    store::private(&builds)?;
    let feature_map = checkout(src.dir.path(), args.backend)?;
    let enabled = expand(&feature_map, features)?;
    let features = &enabled;
    let plan = json!({"format":1,"backend":args.backend.name(),"target":compiler::target(args.backend),
        "source_hash":src.hash,"revision":src.revision,"board":board,"features":features,"enabled":enabled,
        "protocol":(args.backend==Backend::Native).then_some(crate::native_info::PROTOCOL),
        "tools":compiler::fingerprint(args.backend)?});
    let id = hash(&plan);
    let dest = builds.join(&id);
    let guard = build_lock(&builds, &id)?;
    guard.lock()?;
    if dest.exists() {
        return checked(&dest).with_context(|| {
            format!("inspect this entry with cfbk-emu cache clean {id} before retrying")
        });
    }
    eprintln!(
        "Building {} for {} from {} ({})",
        args.backend.name(),
        board,
        src.revision,
        src.hash
    );
    let binary = compiler::compile(args, src.dir.path(), &plan, &id)?;
    let work = store::temporary().prefix("staging-").tempdir_in(&builds)?;
    let dir = work.path();
    store::private(dir)?;
    let path = dir.join(artifact_name());
    fs::copy(&binary, &path)?;
    File::create_new(dir.join("lease"))?;
    let mut m = json!({"feature_map":feature_map,"plan":plan,"build_id":id,"modified":src.modified,"origin":src.origin,"sha256":digest(&path)?,"bytes":path.metadata()?.len()});
    if args.backend == Backend::Native {
        let output = Command::new(&path).arg("__native-info").output()?;
        ensure!(
            output.status.success(),
            "native worker did not report its capabilities"
        );
        let actual: Value = serde_json::from_slice(&output.stdout)?;
        let mut expected = crate::native_info::identity();
        expected["build_id"] = json!(id);
        expected["revision"] = json!(src.revision);
        expected["board"] = json!(board);
        expected["features"] = json!(features);
        ensure!(
            actual == expected,
            "incompatible native worker, verify protocol, revision, board and features"
        );
        m["worker"] = actual;
    }
    fs::write(dir.join("manifest.json"), m.to_string())?;
    fs::write(dir.join("checksum"), hash(&m))?;
    fs::rename(dir, &dest)?;
    checked(&dest)
}
pub(super) fn pin(args: &NewKey, requested: &str, src: &source::Sources) -> Result<()> {
    if commit_id(requested) {
        ensure!(
            src.revision.eq_ignore_ascii_case(requested),
            "resolved source differs from requested commit"
        );
        if src.modified != Some(false) {
            return Ok(());
        }
        return store_reference(args, &src.revision, src);
    }
    if src.modified == Some(false) && commit_id(&src.revision) {
        store_reference(args, &src.revision, src)?;
    }
    store_reference(args, requested, src)
}
fn store_reference(args: &NewKey, requested: &str, src: &source::Sources) -> Result<()> {
    let root = cache_dir(args)?;
    let path = reference(&root, requested);
    let mut tmp = tempfile::NamedTempFile::new_in(root.join("sources"))?;
    if let Ok(old) = store::read(&path)
        && (old["revision"] != src.revision || old["source_hash"] != src.hash)
    {
        eprintln!(
            "{requested} moved from {} ({}) to {} ({})",
            old["revision"], old["source_hash"], src.revision, src.hash
        );
    }
    let entry = json!({"requested":requested,"revision":src.revision,"source_hash":src.hash,"origin":src.origin,"modified":src.modified});
    write!(tmp, "{entry}")?;
    // Record the association before advancing the branch. An explicit build
    // ID can still satisfy the original profile after a later checkout.
    let mut history = tempfile::NamedTempFile::new_in(root.join("sources"))?;
    write!(history, "{entry}")?;
    history.persist(previous(&root, requested, &entry))?;
    tmp.persist(path)?;
    Ok(())
}
pub(in crate::app) fn manage(args: CacheArgs) -> Result<Value> {
    let root = match args.cache {
        Some(p) => p,
        None => default_dir()?,
    };
    let mut entries_out = vec![];
    ensure!(
        !args.apply || args.operation == CacheOp::Clean,
        "--apply requires cache clean"
    );
    ensure!(
        args.operation != CacheOp::Info || args.id.is_some(),
        "supply the build id"
    );
    if let Some(id) = &args.id {
        validate_id(id)?
    }
    for path in entries(&root)? {
        if args.id.as_ref().is_some_and(|id| !path.ends_with(id)) {
            continue;
        }
        // Keep the entry stable while switching from its shared lease to exclusive cleanup.
        let _guard = if args.operation == CacheOp::Clean {
            let id = path
                .file_name()
                .and_then(|v| v.to_str())
                .context("invalid cache entry")?;
            let guard = build_lock(&root.join("builds"), id)?;
            guard.try_lock().context("cache entry being built")?;
            Some(guard)
        } else {
            None
        };
        let mut manifest = match checked(&path) {
            Ok(artifact) => artifact.manifest,
            Err(e) if args.operation == CacheOp::Clean && args.id.is_some() => {
                // A broken checksum cannot authorize deletion. Require an explicit
                // id, a private directory and the same lease as a healthy build.
                store::private(&path)?;
                ensure!(
                    path.join("lease").symlink_metadata()?.is_file(),
                    "invalid cache lease"
                );
                json!({"build_id":args.id,"invalid":true,"reason":e.to_string()})
            }
            Err(e) => return Err(e),
        };
        if args.operation == CacheOp::Clean {
            let f = File::open(path.join("lease"))?;
            if f.try_lock().is_err()
                || crate::app::library::pinned(
                    path.file_name()
                        .and_then(|v| v.to_str())
                        .context("invalid id")?,
                )?
            {
                manifest["action"] = json!("in-use")
            } else if args.apply {
                let trash = tempfile::tempdir_in(&root)?;
                fs::rename(&path, trash.path().join("entry"))?;
                drop(f);
                trash.close()?;
                manifest["action"] = json!("removed")
            } else {
                manifest["action"] = json!("would-remove")
            }
        }
        entries_out.push(manifest);
    }
    ensure!(
        args.id.is_none() || !entries_out.is_empty(),
        "unknown build"
    );
    Ok(json!(entries_out))
}

#[cfg(test)]
#[path = "cache_tests.rs"]
mod tests;
