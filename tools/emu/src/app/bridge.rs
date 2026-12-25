// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! The owner holds the export socket. Only the child knows which interfaces
//! this revision implements and how to complete the submitted transfers.
use super::*;
use crate::{
    native_bus::{Description, Reply, Request},
    usb_port::UrbSink,
    usbip::{Ret, Urb, UsbDeviceInfo},
    usbip_server,
};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, Sender, SyncSender},
};
use std::thread;

struct Attachment {
    generation: u64,
    replies: Sender<Ret>,
    inspection: crate::usb_port::Inspection,
}
type Active = Arc<Mutex<Option<Attachment>>>;
type Close = Box<dyn FnOnce() + Send>;
#[derive(Default)]
struct State {
    closed: bool,
    socket: Option<Close>,
}
#[derive(Default)]
pub struct Lifetime {
    state: Arc<Mutex<State>>,
    failed: Arc<AtomicBool>,
}
impl Lifetime {
    pub fn check(&self) -> Result<()> {
        ensure!(
            !self.failed.load(Ordering::Acquire),
            "lost: native device pipe failed"
        );
        Ok(())
    }
    pub fn fail(&self) -> Arc<AtomicBool> {
        self.failed.clone()
    }
    pub fn export(
        &self,
        path: Option<&Path>,
        input: SyncSender<String>,
        bus: Receiver<Reply>,
        events: SyncSender<String>,
        until: Instant,
    ) -> Result<u16> {
        let Reply::Ready(description) = bus
            .recv_timeout(until.saturating_duration_since(Instant::now()))
            .context("native USB initialization failed")?
        else {
            bail!("missing native descriptors")
        };
        ensure!(
            description.interfaces.len() == usize::from(description.device.num_interfaces),
            "incorrect USB interface count"
        );
        let (ack, unlinked) = mpsc::sync_channel(1);
        let active: Active = Arc::default();
        let routes = active.clone();
        let observations = events.clone();
        let failed = self.fail();
        thread::spawn(move || {
            for msg in bus {
                match msg {
                    Reply::Complete(id, ret) => {
                        if let Ok(mut guard) = routes.lock()
                            && let Some(connection) = &mut *guard
                            && connection.generation == id
                        {
                            if let Some(line) = connection.inspection.complete(&ret) {
                                let _ = observations.try_send(line);
                            }
                            let _ = connection.replies.send(ret);
                        }
                    }
                    Reply::Unlinked(id, value) if ack.try_send((id, value)).is_ok() => (),
                    _ => {
                        failed.store(true, Ordering::Release);
                        break;
                    }
                }
            }
        });
        let mut port = Port {
            input,
            description,
            active,
            unlinked,
            events,
            transport: if path.is_some() { "usbredir" } else { "usbip" },
            generation: 0,
            failed: self.fail(),
        };
        let state = self.state.clone();
        macro_rules! listen {
            ($listener:expr,$serve:expr) => {{
                let listener = $listener;
                listener.set_nonblocking(true)?;
                thread::spawn(move || {
                    loop {
                        if state.lock().is_ok_and(|s| s.closed) {
                            break;
                        }
                        let socket = match listener.accept() {
                            Ok((socket, _)) => socket,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(8));
                                continue;
                            }
                            Err(_) => {
                                port.failed.store(true, Ordering::Release);
                                break;
                            }
                        };
                        // BSD can inherit O_NONBLOCK from the listening socket.
                        if socket.set_nonblocking(false).is_err() {
                            continue;
                        }
                        let Ok(copy) = socket.try_clone() else {
                            continue;
                        };
                        {
                            let Ok(mut s) = state.lock() else { break };
                            if s.closed {
                                break;
                            }
                            s.socket = Some(Box::new(move || {
                                let _ = copy.shutdown(Shutdown::Both);
                            }));
                        }
                        let _ = $serve(socket, &mut port);
                        if let Ok(mut s) = state.lock() {
                            s.socket = None
                        }
                    }
                });
            }};
        }
        #[cfg(unix)]
        if let Some(path) = path {
            listen!(
                std::os::unix::net::UnixListener::bind(path)?,
                crate::usbredir::serve
            );
            return Ok(0);
        }
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port_number = listener.local_addr()?.port();
        listen!(listener, serve_usbip);
        Ok(port_number)
    }
}
fn serve_usbip(socket: TcpStream, port: &mut Port) -> std::io::Result<()> {
    usbip_server::serve_client(socket, port);
    Ok(())
}
impl Drop for Lifetime {
    fn drop(&mut self) {
        if let Ok(mut s) = self.state.lock() {
            s.closed = true;
            if let Some(close) = s.socket.take() {
                close()
            }
        }
    }
}

struct Port {
    input: SyncSender<String>,
    description: Description,
    active: Active,
    unlinked: Receiver<(u32, bool)>,
    events: SyncSender<String>,
    transport: &'static str,
    generation: u64,
    failed: Arc<AtomicBool>,
}
impl Port {
    fn write(&self, msg: Request) {
        if let Ok(line) = serde_json::to_string(&msg)
            && line.len() as u64 + 2 <= crate::native_bus::LIMIT
            && self.input.try_send(format!("@{line}")).is_ok()
        {
            return;
        }
        self.failed.store(true, Ordering::Release);
    }
    fn event(&self, state: &str) {
        if self
            .events
            .try_send(json!({(self.transport):state}).to_string())
            .is_err()
        {
            self.failed.store(true, Ordering::Release)
        }
    }
}
impl usbip_server::Backend for Port {
    fn device(&self) -> UsbDeviceInfo {
        self.description.device.clone()
    }
    fn interfaces(&self) -> Vec<[u8; 3]> {
        self.description.interfaces.clone()
    }
}
impl UrbSink for Port {
    fn attach(&mut self, rets: Sender<Ret>) {
        self.generation += 1;
        if let Ok(mut slot) = self.active.lock() {
            *slot = Some(Attachment {
                generation: self.generation,
                replies: rets,
                inspection: Default::default(),
            })
        }
        self.write(Request::Attach(self.generation));
        self.event("attached");
    }
    fn submit(&mut self, urb: Urb) {
        if let Ok(mut guard) = self.active.lock()
            && let Some(connection) = &mut *guard
            && let Some(line) = connection.inspection.observe(&urb)
        {
            let _ = self.events.try_send(line);
        }
        self.write(Request::Submit(urb))
    }
    fn unlink(&mut self, id: u32) -> bool {
        self.write(Request::Unlink(id));
        if let Ok((got, ok)) = self.unlinked.recv_timeout(Duration::from_secs(3))
            && got == id
        {
            if ok
                && let Ok(mut guard) = self.active.lock()
                && let Some(connection) = &mut *guard
            {
                connection.inspection.unlink(id);
            }
            return ok;
        }
        self.failed.store(true, Ordering::Release);
        false
    }
    fn reset(&mut self) {
        if let Ok(mut guard) = self.active.lock()
            && let Some(connection) = &mut *guard
        {
            connection.inspection.reset();
        }
        self.write(Request::Reset)
    }
    fn detach(&mut self) {
        self.write(Request::Detach);
        if let Ok(mut slot) = self.active.lock() {
            *slot = None
        }
        self.event("detached");
    }
}
