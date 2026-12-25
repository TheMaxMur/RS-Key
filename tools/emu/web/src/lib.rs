// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! The display board for a browser tab: what the page's worker calls. Everything
//! behind it is ordinary Rust, tested on the host.

mod ctap;
mod finger;
mod host;
mod link;
mod session;

use std::sync::Mutex;

use wasm_bindgen::prelude::wasm_bindgen;

use ctap::{Answer, Assertion, Created, Failure, Kind, Request, User, Verify};
use host::Refused;
use session::{Power, Session};

/// The panic message, readable after the trap that follows it.
static PANIC: Mutex<String> = Mutex::new(String::new());

#[wasm_bindgen(start)]
pub fn keep_panics() {
    std::panic::set_hook(Box::new(|info| {
        if let Ok(mut message) = PANIC.try_lock() {
            *message = info.to_string();
        }
    }));
}

#[wasm_bindgen]
pub fn last_panic() -> String {
    PANIC.try_lock().map(|m| m.clone()).unwrap_or_default()
}

#[wasm_bindgen]
pub fn screen_width() -> usize {
    rsk_emu_chip::panel::WIDTH
}

#[wasm_bindgen]
pub fn screen_height() -> usize {
    rsk_emu_chip::panel::HEIGHT
}

#[wasm_bindgen]
pub fn flash_size() -> usize {
    session::FLASH
}

#[wasm_bindgen]
pub fn sector_size() -> usize {
    rsk_emu_chip::flash::SECTOR
}

#[wasm_bindgen]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// Powered, and not yet configured on USB.
    Starting,
    Ready,
    /// A ceremony waits for the person in front of the key.
    Asking,
    /// USB is unusable while the screen still runs.
    Offline,
    Bootloader,
    Dead,
}

#[wasm_bindgen]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verification {
    Required,
    Preferred,
    Discouraged,
}

impl From<Verification> for Verify {
    fn from(v: Verification) -> Self {
        match v {
            Verification::Required => Self::Required,
            Verification::Preferred => Self::Preferred,
            Verification::Discouraged => Self::Discouraged,
        }
    }
}

/// One WebAuthn call on its way to the key.
#[wasm_bindgen]
pub struct Call(Request);

fn digest(hash: &[u8]) -> Result<[u8; 32], String> {
    hash.try_into()
        .map_err(|_| "a client data hash is 32 bytes".into())
}

#[wasm_bindgen]
impl Call {
    #[expect(
        clippy::too_many_arguments,
        reason = "one flat call across the JavaScript boundary"
    )]
    pub fn create(
        hash: &[u8],
        rp_id: String,
        rp_name: String,
        user_id: Vec<u8>,
        user_name: String,
        display_name: String,
        algorithms: Vec<i32>,
        discoverable: bool,
        verification: Verification,
    ) -> Result<Call, String> {
        let user = User {
            id: user_id,
            name: user_name,
            display_name,
        };
        Ok(Self(Request {
            kind: Kind::Create {
                rp_name,
                user,
                algorithms,
                discoverable,
            },
            rp_id,
            client_data_hash: digest(hash)?,
            credentials: Vec::new(),
            verify: verification.into(),
            ext: Default::default(),
        }))
    }

    pub fn get(hash: &[u8], rp_id: String, verification: Verification) -> Result<Call, String> {
        Ok(Self(Request {
            kind: Kind::Get,
            rp_id,
            client_data_hash: digest(hash)?,
            credentials: Vec::new(),
            verify: verification.into(),
            ext: Default::default(),
        }))
    }

    pub fn cred_blob(&mut self, data: Vec<u8>) {
        self.0.ext.cred = Some(data);
    }
    pub fn prf(&mut self, salts: Vec<u8>, iv: &[u8]) -> Result<(), String> {
        if !matches!(salts.len(), 0 | 32 | 64) {
            return Err("invalid PRF salts".into());
        }
        self.0.ext.iv = iv.try_into().map_err(|_| "invalid IV")?;
        self.0.ext.hmac = true;
        self.0.ext.salts = salts;
        Ok(())
    }
    pub fn large_blob(
        &mut self,
        op: &str,
        data: Vec<u8>,
        size: u32,
        nonce: &[u8],
    ) -> Result<(), String> {
        self.0.ext.large = match op {
            "required" => ctap::Large::Required,
            "preferred" => ctap::Large::Preferred,
            "read" => ctap::Large::Read,
            "write" => ctap::Large::Write {
                compressed: data,
                size,
                nonce: nonce.try_into().map_err(|_| "invalid nonce")?,
            },
            _ => return Err("unknown large blob operation".into()),
        };
        Ok(())
    }

    /// One more excludeCredentials or allowCredentials entry.
    pub fn list(&mut self, credential: Vec<u8>) {
        self.0.credentials.push(credential);
    }
}

#[wasm_bindgen]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Created,
    Asserted,
    /// The key answered with [`Outcome::status`].
    Status,
    NoVerification,
    TooLarge,
    Lost,
}

/// How a ceremony ended. The getters that do not fit the verdict are empty.
#[wasm_bindgen]
pub struct Outcome {
    shared: Option<rsk_secret::Secret<[u8; 64]>>,
    verdict: Verdict,
    status: u8,
    message: String,
    created: Option<Created>,
    assertions: Vec<Assertion>,
}

impl From<Result<Answer, Refused>> for Outcome {
    fn from(result: Result<Answer, Refused>) -> Self {
        let mut o = Self {
            shared: None,
            verdict: Verdict::Lost,
            status: 0,
            message: String::new(),
            created: None,
            assertions: Vec::new(),
        };
        match result {
            Ok(Answer::Created(c)) => {
                o.verdict = Verdict::Created;
                o.created = Some(c);
            }
            Ok(Answer::Assertions(a)) => {
                o.verdict = Verdict::Asserted;
                o.assertions = a;
            }
            Err(Refused::Key(Failure::Status(status))) => {
                o.verdict = Verdict::Status;
                o.status = status;
            }
            Err(Refused::Key(Failure::NoVerification)) => o.verdict = Verdict::NoVerification,
            Err(Refused::Key(Failure::TooLarge)) => o.verdict = Verdict::TooLarge,
            Err(Refused::Key(Failure::Malformed(why)) | Refused::Lost(why)) => o.message = why,
        }
        o
    }
}

#[wasm_bindgen]
impl Outcome {
    #[wasm_bindgen(getter)]
    pub fn verdict(&self) -> Verdict {
        self.verdict
    }

    #[wasm_bindgen(getter)]
    pub fn status(&self) -> u8 {
        self.status
    }

    #[wasm_bindgen(getter)]
    pub fn message(&self) -> String {
        self.message.clone()
    }

    pub fn supported(&self) -> bool {
        self.created.as_ref().is_some_and(|c| c.supported)
    }
    pub fn written(&self, index: usize) -> Option<bool> {
        match &self.assertions.get(index)?.blob {
            ctap::Blob::Written(ok) => Some(*ok),
            _ => None,
        }
    }
    pub fn blob(&self, index: usize) -> Option<Vec<u8>> {
        match &self.assertions.get(index)?.blob {
            ctap::Blob::Data(b, _) => Some(b.clone()),
            _ => None,
        }
    }
    pub fn original_size(&self, index: usize) -> Option<u32> {
        match &self.assertions.get(index)?.blob {
            ctap::Blob::Data(_, n) => Some(*n),
            _ => None,
        }
    }
    pub fn prf(&self, encrypted: &[u8], output: &mut [u8]) -> Result<(), String> {
        use rsk_crypto::pinproto::{PinProto, decrypt};
        if !matches!(output.len(), 32 | 64) || encrypted.len() != output.len() + 16 {
            return Err("invalid PRF length".into());
        }
        let shared = self.shared.as_ref().ok_or("no PRF exchange")?;
        decrypt(PinProto::Two, shared.expose(), encrypted, output)
            .map_err(|_| "invalid PRF response")?;
        Ok(())
    }

    pub fn attestation_object(&self, attested: bool) -> Vec<u8> {
        self.created
            .as_ref()
            .map(|c| c.attestation_object(attested))
            .unwrap_or_default()
    }

    pub fn created(&self) -> Result<NewCredential, String> {
        let created = self.created.as_ref().ok_or("nothing was created")?;
        let credential = created.credential().map_err(|e| format!("{e:?}"))?;
        Ok(NewCredential {
            auth_data: created.auth_data.clone(),
            credential,
        })
    }

    #[wasm_bindgen(getter)]
    pub fn count(&self) -> usize {
        self.assertions.len()
    }

    pub fn assertion(&self, index: usize) -> Option<Signed> {
        let a = self.assertions.get(index)?;
        Some(Signed {
            credential: a.credential.clone(),
            auth_data: a.auth_data.clone(),
            signature: a.signature.clone(),
            user: a.user.clone(),
            user_name: a.user_name.clone(),
        })
    }
}

#[wasm_bindgen]
pub struct NewCredential {
    auth_data: Vec<u8>,
    credential: ctap::Credential,
}

#[wasm_bindgen]
impl NewCredential {
    #[wasm_bindgen(getter)]
    pub fn id(&self) -> Vec<u8> {
        self.credential.id.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn auth_data(&self) -> Vec<u8> {
        self.auth_data.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn algorithm(&self) -> i32 {
        self.credential.algorithm
    }

    #[wasm_bindgen(getter)]
    pub fn public_key(&self) -> Option<Vec<u8>> {
        self.credential.spki.clone()
    }
}

#[wasm_bindgen(getter_with_clone)]
pub struct Signed {
    pub credential: Vec<u8>,
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user: Option<Vec<u8>>,
    pub user_name: String,
}

#[wasm_bindgen]
pub struct Board(Session);

#[wasm_bindgen]
impl Board {
    /// `flash` and `fuses` are what an earlier visit kept, or absent for a new board.
    #[wasm_bindgen(constructor)]
    pub fn new(
        rom: Vec<u8>,
        image: &[u8],
        seed: Vec<u8>,
        serial: &[u8],
        flash: Option<Vec<u8>>,
        fuses: Option<Vec<u32>>,
    ) -> Result<Board, String> {
        let serial = serial.try_into().map_err(|_| "a chip ID is 8 bytes")?;
        Session::new(rom, image, seed, serial, flash, fuses).map(Self)
    }

    /// Run up to `ms` of the board's time in at most `steps`; returns the ms run.
    pub fn run(&mut self, ms: f64, steps: u32) -> f64 {
        const NS_PER_MS: f64 = 1e6;
        self.0.run((ms * NS_PER_MS) as u64, steps) as f64 / NS_PER_MS
    }

    #[wasm_bindgen(getter)]
    pub fn state(&mut self) -> State {
        match self.0.power() {
            Power::Dead(_) => return State::Dead,
            Power::Bootloader(_) => return State::Bootloader,
            Power::On => {}
        }
        let host = self.0.host();
        if host.failure().is_some() {
            State::Offline
        } else if host.asks_person() {
            State::Asking
        } else if host.ready() {
            State::Ready
        } else {
            State::Starting
        }
    }

    /// Why the state is what it is, where there is something to say.
    #[wasm_bindgen(getter)]
    pub fn reason(&mut self) -> String {
        match self.0.power() {
            Power::Dead(why) | Power::Bootloader(why) => why.clone(),
            Power::On => self.0.host().failure().unwrap_or_default().into(),
        }
    }

    pub fn press(&mut self, x: u16, y: u16) {
        self.0.pointer().press(x, y);
    }

    pub fn release(&mut self) {
        self.0.pointer().release();
    }

    pub fn button(&mut self, down: bool) {
        self.0.press_button(down);
    }

    pub fn power_cycle(&mut self) {
        self.0.power_cycle();
    }

    pub fn frame(&mut self) -> Option<Vec<u8>> {
        self.0.frame()
    }

    /// `scalar` is a fresh random P-256 private key for this call alone.
    pub fn start(&mut self, call: Call, scalar: &[u8]) -> Result<(), String> {
        let scalar = scalar.try_into().map_err(|_| "a scalar is 32 bytes")?;
        self.0.start(call.0, scalar)
    }

    pub fn cancel(&mut self) {
        self.0.cancel();
    }

    pub fn outcome(&mut self) -> Option<Outcome> {
        let host = self.0.host();
        let mut outcome = Outcome::from(host.outcome()?);
        outcome.shared = host.shared.take();
        Some(outcome)
    }

    pub fn packet(&mut self) -> Option<host::Packet> {
        self.0.host().packets.pop_front()
    }

    /// Flash sectors that changed since the last call.
    pub fn take_dirty(&mut self) -> Vec<u32> {
        self.0.take_dirty().into_iter().map(|s| s as u32).collect()
    }

    pub fn sector(&self, index: usize) -> Vec<u8> {
        self.0.sector(index).to_vec()
    }

    pub fn fuses(&self) -> Vec<u32> {
        self.0.fuses()
    }

    pub fn burned(&mut self) -> Option<Vec<u32>> {
        self.0.burned()
    }
}
