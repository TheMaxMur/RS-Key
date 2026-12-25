// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! The computer the key is plugged into: it configures the device, opens a CTAPHID
//! channel and runs one ceremony at a time.

use rsk_emu_chip::enumerate::{Configure, Next};
use rsk_emu_chip::hc::{Completion, Hc, Outcome};

use super::ctap::{Answer, Ceremony, Failure, Request, Step};
use super::link::{Event, Link};

const NONCE: [u8; 8] = *b"rsk-emu\0";

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The key left the bus, or its transport failed, under the ceremony.
    Lost(String),
    Key(Failure),
}

enum Stage {
    Attaching(Configure),
    Opening(Link),
    Ready(Link),
    Failed(String),
}

#[wasm_bindgen::prelude::wasm_bindgen]
pub struct Packet {
    pub command: u8,
    pub status: Option<u8>,
    pub length: usize,
    #[wasm_bindgen(getter_with_clone)]
    pub bytes: Option<Vec<u8>>,
    pub at: f64,
}

pub struct Host {
    pub packets: std::collections::VecDeque<Packet>,
    pub shared: Option<rsk_secret::Secret<[u8; 64]>>,
    command: u8,
    now: u64,
    start: u64,
    stage: Stage,
    ceremony: Option<Ceremony>,
    outcome: Option<Result<Answer, Refused>>,
    person: bool,
}

impl Default for Host {
    fn default() -> Self {
        Self {
            packets: Default::default(),
            shared: None,
            command: 0,
            now: 0,
            start: 0,
            stage: Stage::Attaching(Configure::Idle),
            ceremony: None,
            outcome: None,
            person: false,
        }
    }
}

impl Host {
    pub fn ready(&self) -> bool {
        matches!(self.stage, Stage::Ready(_))
    }

    pub fn failure(&self) -> Option<&str> {
        match &self.stage {
            Stage::Failed(why) => Some(why),
            _ => None,
        }
    }

    /// Whether the key says it waits for the person in front of it.
    pub fn asks_person(&self) -> bool {
        self.person
    }

    pub fn outcome(&mut self) -> Option<Result<Answer, Refused>> {
        self.outcome.take()
    }

    pub fn start(&mut self, hc: &mut Hc, r: Request, scalar: [u8; 32]) -> Result<(), String> {
        let Stage::Ready(link) = &self.stage else {
            return Err("the key is not connected yet".into());
        };
        if self.ceremony.is_some() || self.outcome.is_some() {
            return Err("the key is busy with another request".into());
        }
        let (ceremony, first) = Ceremony::begin(r, scalar);
        self.packets.clear();
        self.shared = None;
        self.start = self.now;
        self.command = first.first().copied().unwrap_or_default();
        self.packets.push_back(Packet {
            command: self.command,
            status: None,
            length: first.len(),
            bytes: Some(first.clone()),
            at: 0.,
        });
        link.send(hc, &first);
        self.ceremony = Some(ceremony);
        Ok(())
    }

    pub fn cancel(&self, hc: &mut Hc) {
        if let (Stage::Ready(link), Some(_)) = (&self.stage, &self.ceremony) {
            link.cancel(hc);
        }
    }

    /// The key lost power or reset under whatever was running.
    pub fn unplugged(&mut self) {
        let outcome = self.outcome.take();
        let ran = self.ceremony.is_some();
        *self = Self::default();
        self.outcome = if ran {
            Some(Err(Refused::Lost("the key restarted".into())))
        } else {
            outcome
        };
    }

    pub fn poll(&mut self, hc: &mut Hc, now_ns: u64, cycle: u64) {
        self.now = now_ns;
        for done in hc.poll(now_ns, cycle) {
            self.completed(hc, done);
        }
        if matches!(self.stage, Stage::Attaching(Configure::Idle)) && hc.ready() {
            self.stage = Stage::Attaching(Configure::start(hc));
        }
    }

    fn completed(&mut self, hc: &mut Hc, done: Completion) {
        let stage = std::mem::replace(&mut self.stage, Stage::Attaching(Configure::Idle));
        self.stage = match stage {
            Stage::Attaching(state) if state.waits_on(done.id) => match done.outcome {
                Outcome::Done(data) => match state.advance(data, hc) {
                    Ok(Next::Waiting(state)) => Stage::Attaching(state),
                    Ok(Next::Described(dev)) => Stage::Attaching(Configure::set(dev, hc)),
                    Ok(Next::Configured(dev)) => match dev.fido {
                        Some(pair) => Stage::Opening(Link::open(hc, pair, NONCE)),
                        None => Stage::Failed("the key has no FIDO interface".into()),
                    },
                    Err(why) => Stage::Failed(why),
                },
                Outcome::Stall => Stage::Failed("the key refused its USB configuration".into()),
                Outcome::Gone => Stage::Attaching(Configure::Idle),
            },
            Stage::Opening(mut link) => match link.completed(hc, &done) {
                Some(Event::Ready) => Stage::Ready(link),
                Some(Event::Gone) => Stage::Attaching(Configure::Idle),
                Some(Event::Broken(why)) => Stage::Failed(why),
                _ => Stage::Opening(link),
            },
            Stage::Ready(mut link) => match link.completed(hc, &done) {
                Some(Event::Gone) => {
                    self.finish(Err(Refused::Lost("the key left the USB bus".into())));
                    Stage::Attaching(Configure::Idle)
                }
                Some(event) => {
                    self.heard(hc, &link, event);
                    Stage::Ready(link)
                }
                None => Stage::Ready(link),
            },
            other => other,
        };
    }

    fn heard(&mut self, hc: &mut Hc, link: &Link, event: Event) {
        match event {
            Event::Waiting { person } => self.person = person,
            Event::Reply(mut message) => {
                let message = rsk_secret::WipeGuard::new(&mut message);
                self.person = false;
                let Some(ceremony) = &mut self.ceremony else {
                    return;
                };
                let at = self.now.saturating_sub(self.start) as f64 / 1e6;
                if let Some(&status) = message.first() {
                    self.packets.push_back(Packet {
                        command: self.command,
                        status: Some(status),
                        length: message.len(),
                        bytes: ceremony
                            .public_reply(self.command, &message)
                            .then(|| message.to_vec()),
                        at,
                    });
                }
                match ceremony.reply(&message) {
                    Ok(Step::Send(next)) => {
                        self.command = next.first().copied().unwrap_or_default();
                        self.packets.push_back(Packet {
                            command: self.command,
                            status: None,
                            length: next.len(),
                            bytes: (!ceremony.private(self.command)).then(|| next.clone()),
                            at,
                        });
                        link.send(hc, &next);
                    }
                    Ok(Step::Done(answer)) => self.finish(Ok(answer)),
                    Err(why) => self.finish(Err(Refused::Key(why))),
                }
            }
            Event::Broken(why) => self.finish(Err(Refused::Lost(why))),
            Event::Ready | Event::Gone => {}
        }
    }

    fn finish(&mut self, outcome: Result<Answer, Refused>) {
        self.person = false;
        if let Some(mut c) = self.ceremony.take() {
            if outcome.is_ok() {
                self.shared = c.shared.take();
            }
            self.outcome = Some(outcome);
        }
    }
}
