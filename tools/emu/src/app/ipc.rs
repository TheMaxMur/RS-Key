// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
#[cfg(windows)]
use interprocess::local_socket::{
    GenericNamespaced, Listener, ListenerOptions, Stream, prelude::*,
};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::{UnixListener as Listener, UnixStream as Stream};
use std::sync::{Arc, Mutex, mpsc};

const LIMIT: usize = 65536;

#[cfg(all(unix, test))]
#[path = "ipc_tests.rs"]
mod tests;

fn frame(stream: &mut Stream) -> Result<Value> {
    let mut line = Vec::new();
    BufReader::new(stream.take(LIMIT as u64 + 1)).read_until(b'\n', &mut line)?;
    ensure!(
        line.len() <= LIMIT && line.last() == Some(&b'\n'),
        "invalid control frame"
    );
    serde_json::from_slice(&line).context("invalid control JSON")
}

fn write(stream: &mut Stream, body: &Value) -> Result<()> {
    let mut wire = serde_json::to_vec(body)?;
    wire.push(b'\n');
    ensure!(wire.len() <= LIMIT, "oversized control message");
    #[cfg(unix)]
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(&wire)?;
    Ok(())
}
#[cfg(windows)]
fn pipe_name(path: &Path) -> Result<String> {
    let address = std::fs::read_to_string(path)?;
    let name = address
        .strip_prefix(r"\\.\pipe\")
        .filter(|s| {
            s.starts_with("cfbk-emu-")
                && s.len() == 40
                && s[8..].bytes().all(|c| c.is_ascii_hexdigit())
        })
        .context("invalid pipe")?;
    Ok(name.to_owned())
}

fn send_request(stream: &mut Stream, body: &Value) -> Result<()> {
    // Darwin rejects SO_RCVTIMEO after the peer has closed, even when
    // its complete reply is still queued. Arm it before the owner can reply.
    #[cfg(unix)]
    {
        let wait = if body["action"] == "cycle" {
            body["timeout"].as_u64().unwrap_or(3600).min(86400) + 60
        } else {
            420
        };
        stream.set_read_timeout(Some(Duration::from_secs(wait)))?;
    }
    write(stream, body)
}

pub fn request(path: &Path, mut body: Value) -> Result<Value> {
    #[cfg(unix)]
    let mut stream = Stream::connect(path).context("cannot reach key owner")?;
    #[cfg(windows)]
    let mut stream = { Stream::connect(pipe_name(path)?.to_ns_name::<GenericNamespaced>()?)? };
    body["v"] = json!(1);
    body["id"] = json!(1);
    send_request(&mut stream, &body)?;
    let reply = frame(&mut stream).and_then(|reply| {
        ensure!(
            reply["v"] == 1
                && reply["id"] == 1
                && (reply.get("result").is_some() ^ reply.get("error").is_some()),
            "unexpected reply"
        );
        Ok(reply)
    });
    let reply = match reply {
        Err(_)
            if matches!(
                body["action"].as_str(),
                Some(
                    "button"
                        | "press"
                        | "touch"
                        | "deny"
                        | "select"
                        | "approve"
                        | "enter-pin"
                        | "release"
                        | "wake"
                )
            ) =>
        {
            bail!("uncertain: input may have reached the key, check status before continuing");
        }
        other => other?,
    };
    if let Some(err) = reply.get("error") {
        bail!("{}: {}", err["code"], err["message"])
    }
    reply.get("result").cloned().context("missing result")
}

pub struct Endpoint {
    path: PathBuf,
    owner: Option<std::fs::File>,
}
impl Endpoint {
    pub(super) fn ready(&self) -> Result<()> {
        if let Some(guard) = &self.owner {
            guard.set_len(0)?;
        }
        Ok(())
    }
}

// A socket can already exist while firmware boots. Listing keys must not
// block on a request to an owner which has not started its listener yet.
pub(super) fn starting(path: &Path) -> bool {
    path.with_extension("owner")
        .symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.len() == 1)
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
fn stale_socket(path: &Path, meta: &std::fs::Metadata) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        Ok(meta.file_type().is_socket()
            && Stream::connect(path)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused))
    }
    #[cfg(windows)]
    {
        Ok(meta.is_file()
            && meta.len() < 128
            && Stream::connect(pipe_name(path)?.to_ns_name::<GenericNamespaced>()?)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound))
    }
}

// Discovery must not remove paths or probe a live owner with an empty request.
pub(super) fn abandoned(path: &Path) -> bool {
    let Ok(owner) = std::fs::File::open(path.with_extension("owner")) else {
        return false;
    };
    owner.try_lock_shared().is_ok()
        && path
            .symlink_metadata()
            .is_ok_and(|m| stale_socket(path, &m).unwrap_or(false))
}

// A crash can leave a name behind. Only reclaim entries in our own
// registry, never a caller-supplied socket in another directory.
fn reserve_name(path: &Path) -> Result<Option<std::fs::File>> {
    if path.parent() != Some(directory().as_path()) || path.extension().is_none_or(|s| s != "sock")
    {
        return Ok(None);
    }
    let marker = path.with_extension("owner");
    if let Ok(meta) = marker.symlink_metadata() {
        ensure!(meta.is_file(), "invalid owner file");
    }
    let guard = std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(marker)?;
    guard.try_lock().context("control socket already in use")?;
    if let Ok(meta) = path.symlink_metadata() {
        ensure!(stale_socket(path, &meta)?, "control socket already in use");
        std::fs::remove_file(path)?;
    }
    guard.set_len(1)?;
    Ok(Some(guard))
}
pub fn bind(path: &Path) -> Result<(Endpoint, Listener)> {
    store::private(path.parent().context("missing socket directory")?)?;
    let owner = reserve_name(path)?;
    #[cfg(unix)]
    let listener =
        Listener::bind(path).context("control socket already in use or path too long")?;
    #[cfg(windows)]
    let listener = {
        use interprocess::os::windows::{
            local_socket::ListenerOptionsExt, security_descriptor::SecurityDescriptor,
        };
        // A pipe name is global even if its discovery file is private.
        let sid = store::user_sid()?;
        let acl = SecurityDescriptor::deserialize(&widestring::U16CString::from_str(format!(
            "D:P(A;;GA;;;{sid})"
        ))?)?;
        let name = format!("cfbk-emu-{}", id()?);
        let listener = ListenerOptions::new()
            .name(name.as_str().to_ns_name::<GenericNamespaced>()?)
            .security_descriptor(acl)
            .create_sync()?;
        std::fs::File::create_new(path)?.write_all(format!(r"\\.\pipe\{name}").as_bytes())?;
        listener
    };
    Ok((
        Endpoint {
            path: path.into(),
            owner,
        },
        listener,
    ))
}
pub type Shared = Arc<Mutex<control::Owner>>;
fn reply(state: &Shared, q: &Value) -> Value {
    let id = q.get("id").filter(|v| v.is_u64() || v.is_i64());
    let fail =
        |code: &str, message: &str| json!({"v":1,"id":id,"error":{"code":code,"message":message}});
    if q["v"] != 1 {
        return fail("version", "expected Control API v1");
    }
    if id.is_none() || !q["action"].is_string() {
        return fail("invalid", "expected action and id");
    }
    if q.get("lease").is_some_and(|lease| !lease.is_string()) {
        return fail("invalid", "expected a lease token");
    }
    let start = Instant::now();
    loop {
        let result = match state.lock() {
            Ok(mut key) => key.apply(q, start),
            Err(_) => return fail("lost", "owner stopped"),
        };
        match result {
            Ok(Some(data)) => return json!({"v":1,"id":q["id"],"result":data}),
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => {
                let text = e.to_string();
                let (code, msg) = text
                    .split_once(": ")
                    .filter(|(code, _)| {
                        matches!(
                            *code,
                            "busy"
                                | "stale"
                                | "unsupported"
                                | "gap"
                                | "timeout"
                                | "cancelled"
                                | "state"
                                | "forbidden"
                                | "lost"
                                | "uncertain"
                                | "saved"
                        )
                    })
                    .unwrap_or(("invalid", &text));
                return fail(code, msg);
            }
        }
    }
}

pub fn listen(listener: Listener, owner: &Shared) -> mpsc::Receiver<()> {
    let (sent, stopped) = mpsc::channel();
    let weak = Arc::downgrade(owner);
    std::thread::spawn(move || {
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for incoming in listener.incoming() {
            use std::sync::atomic::Ordering::Relaxed;
            let Ok(mut stream) = incoming else { continue };
            let Some(state) = weak.upgrade() else { break };
            if active.load(Relaxed) >= 32 {
                continue;
            }
            let count = active.clone();
            count.fetch_add(1, Relaxed);
            let sent = sent.clone();
            std::thread::spawn(move || {
                #[cfg(unix)]
                let request = stream
                    .set_read_timeout(Some(Duration::from_secs(60)))
                    .map_err(anyhow::Error::from)
                    .and_then(|()| frame(&mut stream));
                #[cfg(windows)]
                let request = frame(&mut stream);
                let result = match &request {
                    Ok(q) => reply(&state, q),
                    Err(_) => {
                        json!({"v":1,"id":null,"error":{"code":"invalid","message":"bad frame"}})
                    }
                };
                let _ = write(&mut stream, &result);
                if request.is_ok_and(|q| q["action"] == "stop") && result.get("result").is_some() {
                    // The Windows local-socket flush is a no-op. Its background
                    // pipe drain dies with the owner process.
                    #[cfg(windows)]
                    {
                        let Stream::NamedPipe(pipe) = &stream;
                        let _ = pipe.inner().flush();
                    }
                    let _ = sent.send(());
                }
                count.fetch_sub(1, Relaxed);
            });
        }
    });
    stopped
}
