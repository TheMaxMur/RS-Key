// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Only an explicit build may import a checkout or resolve a remote ref.
use super::*;
#[path = "../../../inputs.rs"]
mod inputs;
const PACK: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/source.zip"));
pub const BUILTIN: &str = env!("CFBK_INPUT_HASH");
pub const REVISION: &str = env!("CFBK_SOURCE_REVISION");
const ORIGIN: &str = "https://github.com/cofob/cfb-Key.git";

pub struct Sources {
    pub hash: String,
    pub revision: String,
    pub modified: Option<bool>,
    pub origin: &'static str,
    pub dir: tempfile::TempDir,
}
pub fn validate(rev: &str) -> Result<()> {
    ensure!(
        !rev.is_empty()
            && rev.len() <= 128
            && !rev.starts_with(['-', '/', '.'])
            && !rev.ends_with(['/', '.'])
            && !rev.contains("..")
            && !rev.contains("//")
            && rev
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_/.".contains(&c)),
        "invalid build.revision, use a branch, tag or commit"
    );
    Ok(())
}
fn git(root: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .current_dir(root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .args(args)
        .output()
        .context("Git is unavailable")?;
    ensure!(
        out.status.success(),
        "cannot resolve device revision: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}
pub fn local_revision(root: &Path) -> Option<String> {
    root.join(".git")
        .exists()
        .then(|| git(root, &["rev-parse", "HEAD"]).ok())
        .flatten()
}
pub fn unpack(zip: &Path, hash: &str) -> Result<tempfile::TempDir> {
    ensure!(
        zip.symlink_metadata()?.is_file() && digest(zip)? == hash,
        "damaged source archive"
    );
    let dir = tempfile::tempdir()?;
    let mut archive = zip::ZipArchive::new(fs::File::open(zip)?)?;
    for i in 0..archive.len() {
        let mut f = archive.by_index(i)?;
        let dest = dir
            .path()
            .join(f.enclosed_name().context("unsafe source path")?);
        ensure!(f.is_file() && !f.is_symlink(), "invalid source member");
        fs::create_dir_all(dest.parent().context("missing source directory")?)?;
        std::io::copy(&mut f, &mut fs::File::create_new(dest)?)?;
    }
    Ok(dir)
}
fn remote(rev: &str) -> Result<(tempfile::TempDir, String)> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    git(root, &["init", "--quiet"])?;
    let hex = rev.bytes().all(|c| c.is_ascii_hexdigit());
    if hex && (7..40).contains(&rev.len()) {
        git(
            root,
            &[
                "fetch",
                "--tags",
                ORIGIN,
                "+refs/heads/*:refs/remotes/origin/*",
            ],
        )?;
    } else {
        git(root, &["fetch", "--no-tags", "--depth=1", ORIGIN, rev])?;
    }
    let id = git(
        root,
        &[
            "rev-parse",
            "--verify",
            &format!(
                "{}^{{commit}}",
                if hex && (7..40).contains(&rev.len()) {
                    rev
                } else {
                    "FETCH_HEAD"
                }
            ),
        ],
    )?;
    git(root, &["checkout", "--detach", "--quiet", &id])?;
    Ok((dir, id))
}
pub fn obtain(args: &NewKey, local: Option<&Path>, revision: Option<&str>) -> Result<Sources> {
    let dir = cache::cache_dir(args)?.join("sources");
    store::private(dir.parent().context("missing cache root")?)?;
    store::private(&dir)?;
    let tmp = tempfile::tempdir_in(&dir)?;
    let packed = tmp.path().join("inputs.zip");
    let mut modified = Some(false);
    let (origin, actual) = if let Some(root) = local {
        let root = root.canonicalize()?;
        let sha = local_revision(&root);
        let mut status = vec!["status", "--porcelain", "--untracked-files=all", "--"];
        status.extend_from_slice(inputs::ROOTS);
        modified = sha
            .as_ref()
            .and_then(|_| git(&root, &status).ok())
            .map(|v| !v.is_empty());
        if let Some(rev) = revision {
            ensure!(
                sha.as_deref()
                    == Some(&git(
                        &root,
                        &["rev-parse", "--verify", &format!("{rev}^{{commit}}")]
                    )?),
                "build.revision differs from --source HEAD"
            );
        }
        inputs::pack(&root, &packed).context(
            "could not package the cfb-Key worker and firmware sources in the local cache",
        )?;
        ("local", sha.unwrap_or_else(|| "local".into()))
    } else if let Some(rev) = revision {
        if args.offline {
            let info = cache::source_reference(args, rev)?;
            let hash = info["source_hash"]
                .as_str()
                .context("missing source hash")?
                .to_owned();
            cache::validate_id(&hash)?;
            return Ok(Sources {
                dir: unpack(&dir.join(format!("{hash}.zip")), &hash)?,
                hash,
                modified: info["modified"].as_bool(),
                origin: if info["origin"] == "local" {
                    "local"
                } else {
                    "official"
                },
                revision: info["revision"]
                    .as_str()
                    .context("missing cached revision")?
                    .into(),
            });
        }
        let (tree, id) = remote(rev)?;
        inputs::pack(tree.path(), &packed)
            .context("incompatible revision, missing native worker or firmware sources")?;
        ("official", id)
    } else {
        fs::write(&packed, PACK)?;
        ensure!(digest(&packed)? == BUILTIN, "damaged bundled sources");
        ("builtin", REVISION.into())
    };
    let hash = digest(&packed)?;
    let dest = dir.join(format!("{hash}.zip"));
    if let Err(e) = fs::hard_link(&packed, &dest)
        && e.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(e.into());
    }
    Ok(Sources {
        dir: unpack(&dest, &hash)?,
        revision: actual,
        modified,
        hash,
        origin,
    })
}
