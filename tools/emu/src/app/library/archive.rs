// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use std::io::{Read, Write};

const MAX_FILE: u64 = 64 << 20;
const FILES: [&str; 5] = [
    ".build.json",
    "native.store",
    "picoem.store",
    "native.store.otp",
    "picoem.store.otp",
];

pub(in crate::app) fn export(kind: Kind, which: &str, dest: &Path) -> Result<Value> {
    let c = Catalog::open()?;
    let entry = c.find(kind, which)?;
    let _guard = entry.idle()?;
    let path = entry.verify()?;
    let _writer = store::lock(&path)?;
    let mut tmp = NamedTempFile::new_in(
        std::path::absolute(dest)?
            .parent()
            .context("missing parent")?,
    )?;
    let mut zip = zip::ZipWriter::new(tmp.as_file_mut());
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip.start_file("metadata.json", opts)?;
    serde_json::to_writer(
        &mut zip,
        &json!({"format":1,"kind":kind.folder(),"hashes":hashes(&path)?}),
    )?;
    for file in FILES {
        let src = path.join(file);
        if src.is_file() {
            zip.start_file(file, opts)?;
            std::io::copy(&mut File::open(src)?, &mut zip)?;
        }
    }
    zip.finish()?.flush()?;
    tmp.persist_noclobber(dest)?;
    Ok(json!({"private":true,"file":dest}))
}
pub(in crate::app) fn import(src: &Path, name: &str) -> Result<Value> {
    let mut zip = zip::ZipArchive::new(File::open(src)?)?;
    ensure!((3..=4).contains(&zip.len()), "invalid device archive");
    let c = Catalog::open()?;
    let stage = store::temporary().tempdir_in(&c.path)?;
    let generation = id()?;
    let path = stage.path().join(&generation);
    store::private(&path)?;
    let mut meta = None;
    for i in 0..zip.len() {
        let mut f = zip.by_index(i)?;
        ensure!(
            f.is_file() && !f.is_symlink() && f.size() <= MAX_FILE,
            "invalid state entry"
        );
        if f.name()?.as_ref() == "metadata.json" {
            ensure!(meta.is_none() && f.size() <= 65536, "invalid metadata");
            meta = Some(serde_json::from_reader::<_, Value>(f.take(65537))?);
        } else {
            ensure!(FILES.contains(&f.name()?.as_ref()), "unexpected state file");
            let mut out = File::create_new(path.join(f.name()?.as_ref()))?;
            let n = std::io::copy(&mut (&mut f).take(MAX_FILE + 1), &mut out)?;
            ensure!(n == f.size(), "state size mismatch");
        }
    }
    let meta = meta.context("missing metadata")?;
    ensure!(
        meta["format"] == 1 && meta["hashes"] == hashes(&path)?,
        "invalid state or digest"
    );
    let kind = match meta["kind"].as_str() {
        Some("devices") => Kind::Device,
        Some("snapshots") => Kind::Snapshot,
        _ => bail!("unsupported archive"),
    };
    File::create_new(path.join(".rs-key-lab"))?;
    let mut options = ui::defaults();
    options.backend = if path.join("picoem.store").exists() {
        Backend::Picoem
    } else {
        Backend::Native
    };
    options.store = Some(path.clone());
    let build = profile::resolve(&options)?;
    ensure!(
        store::read(&path.join(".build.json"))?["artifacts"][options.backend.name()]
            == build.metadata["sha256"],
        "incompatible artifact"
    );
    c.publish(kind, name, None, stage, &generation)
}
