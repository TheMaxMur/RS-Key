// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! A CTAP client restricted to initial configuration of this child process.
use super::*;
use minicbor::{Decoder, Encoder};
use cfbk_crypto::{
    hash::sha256,
    pinproto::{self, PinProto},
};
use cfbk_fido::consts::{
    CONFIG_SET_MIN_PIN, CONFIG_TOGGLE_ALWAYS_UV, CP_GET_PIN_UV_TOKEN_USING_PIN, CTAP_CLIENT_PIN,
    CTAP_CONFIG, CTAP_GET_INFO,
};
use cfbk_usb::ctaphid::{
    CID_BROADCAST, CTAPHID_CBOR, CTAPHID_INIT, CTAPHID_KEEPALIVE, HID_RPT_SIZE, Outcome,
    Reassembler, TxFrames,
};
const PROTO: PinProto = PinProto::Two;
const WIRE: u8 = 2;
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0; N];
    getrandom::fill(&mut buf).map_err(|_| anyhow::anyhow!("system RNG unavailable"))?;
    Ok(buf)
}
struct Client {
    stream: TcpStream,
    cid: u32,
}
impl Client {
    fn exchange(&mut self, cmd: u8, data: &[u8]) -> Result<Vec<u8>> {
        for report in TxFrames::new(self.cid, cmd, data) {
            self.stream.write_all(&report)?;
        }
        let mut rx = Reassembler::new();
        let mut frame = [0; HID_RPT_SIZE];
        loop {
            self.stream.read_exact(&mut frame)?;
            match rx.feed(&frame) {
                Outcome::None | Outcome::Message(_, CTAPHID_KEEPALIVE) => {}
                Outcome::Message(cid, received) if cid == self.cid && received == cmd => {
                    return Ok(rx.message().to_vec());
                }
                _ => bail!("unexpected CTAPHID response"),
            }
        }
    }
    fn ctap(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let mut reply = self.exchange(CTAPHID_CBOR, data)?;
        let status = *reply.first().context("missing CTAP status")?;
        ensure!(status == 0, "CTAP status {status:02x}");
        reply.remove(0);
        Ok(reply)
    }
    fn pin(&mut self, pin: &str, set: bool) -> Result<Secret<[u8; 32]>> {
        let reply = self.ctap(&[CTAP_CLIENT_PIN, 0xa2, 1, WIRE, 2, 2])?;
        let key = field(Decoder::new(&reply), 1)?;
        let px: &[u8; 32] = field(key.clone(), -2)?.bytes()?.try_into()?;
        let py: &[u8; 32] = field(key, -3)?.bytes()?.try_into()?;
        let scalar = Secret::new(random::<32>()?);
        let (x, y) = pinproto::public_xy(scalar.expose()).context("platform key unavailable")?;
        let mut shared = Secret::<[u8; 64]>::zeroed();
        pinproto::ecdh(PROTO, scalar.expose(), px, py, shared.expose_mut())
            .map_err(|_| anyhow::anyhow!("invalid device agreement"))?;
        let mut e = Encoder::new(vec![CTAP_CLIENT_PIN]);
        e.map(5)?
            .u8(1)?
            .u8(WIRE)?
            .u8(2)?
            .u64(if set {
                3
            } else {
                CP_GET_PIN_UV_TOKEN_USING_PIN
            })?
            .u8(3)?
            .map(5)?
            .u8(1)?
            .u8(2)?
            .u8(3)?
            .i8(-25)?
            .i8(-1)?
            .u8(1)?
            .i8(-2)?
            .bytes(&x)?
            .i8(-3)?
            .bytes(&y)?;
        let mut clear = Secret::<[u8; 64]>::zeroed();
        let n = if set {
            clear
                .expose_mut()
                .get_mut(..pin.len())
                .context("invalid PIN length")?
                .copy_from_slice(pin.as_bytes());
            64
        } else {
            let hash = Secret::new(sha256(pin.as_bytes()));
            clear.expose_mut()[..16].copy_from_slice(&hash.expose()[..16]);
            16
        };
        let mut encrypted = [0; 80];
        let size = pinproto::encrypt(
            PROTO,
            shared.expose(),
            &random()?,
            &clear.expose()[..n],
            &mut encrypted,
        )
        .map_err(|_| anyhow::anyhow!("PIN setup failed"))?;
        let blob = &encrypted[..size];
        if set {
            e.u8(4)?
                .bytes(&auth(shared.expose(), blob)?)?
                .u8(5)?
                .bytes(blob)?;
        } else {
            e.u8(6)?
                .bytes(blob)?
                .u8(9)?
                .u8(cfbk_fido::state::PERM_ACFG)?;
        }
        let reply = self.ctap(&e.into_writer())?;
        let mut token = Secret::<[u8; 32]>::zeroed();
        if !set {
            let encrypted = field(Decoder::new(&reply), 2)?.bytes()?;
            let n = pinproto::decrypt(PROTO, shared.expose(), encrypted, token.expose_mut())
                .map_err(|_| anyhow::anyhow!("invalid configuration token"))?;
            ensure!(n == 32, "unexpected token size");
        }
        Ok(token)
    }
    fn policy(&mut self, token: &[u8], sub: u64, min: Option<u64>) -> Result<()> {
        let mut e = Encoder::new(vec![CTAP_CONFIG]);
        e.map(if min.is_some() { 4 } else { 3 })?.u8(1)?.u64(sub)?;
        let mut message = vec![0xff; 32];
        message.extend([CTAP_CONFIG, u8::try_from(sub)?]);
        if let Some(min) = min {
            e.u8(2)?;
            let pos = e.writer().len();
            e.map(1)?.u8(1)?.u64(min)?;
            message.extend_from_slice(&e.writer()[pos..]);
        }
        e.u8(3)?.u8(WIRE)?.u8(4)?.bytes(&auth(token, &message)?)?;
        self.ctap(&e.into_writer())?;
        Ok(())
    }
}
fn auth(key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
    let mut tag = [0; 32];
    pinproto::authenticate(PROTO, key, data, &mut tag)
        .map_err(|_| anyhow::anyhow!("configuration authentication failed"))?;
    Ok(tag)
}
fn field<'a>(mut d: Decoder<'a>, tag: i32) -> Result<Decoder<'a>> {
    for _ in 0..d.map()?.context("indefinite response")? {
        if d.i32()? == tag {
            return Ok(d);
        }
        d.skip()?;
    }
    bail!("missing CTAP field {tag}")
}
fn option(info: &[u8], name: &str) -> Result<bool> {
    let mut d = field(Decoder::new(info), 4)?;
    for _ in 0..d.map()?.context("indefinite options")? {
        if d.str()? == name {
            return Ok(d.bool()?);
        }
        d.skip()?;
    }
    bail!("missing option {name}")
}
pub fn configure(stream: TcpStream, settings: &Value, verify: bool) -> Result<()> {
    let pin = settings["pin"].as_str().context("missing PIN")?;
    ensure!((4..=63).contains(&pin.len()), "invalid PIN length");
    let mut client = Client {
        stream,
        cid: CID_BROADCAST,
    };
    let nonce = random::<8>()?;
    let init = client.exchange(CTAPHID_INIT, &nonce)?;
    ensure!(init.starts_with(&nonce), "CTAP initialization mismatch");
    client.cid = u32::from_be_bytes(init.get(8..12).context("missing channel")?.try_into()?);
    let info = client.ctap(&[CTAP_GET_INFO])?;
    ensure!(
        option(&info, "clientPin")? == verify,
        "unexpected PIN state"
    );
    let always = settings["always_uv"].as_bool();
    let min = settings["min_pin_length"].as_u64();
    if verify {
        if let Some(required) = always {
            ensure!(option(&info, "alwaysUv")? == required, "alwaysUv mismatch");
        }
        if let Some(required) = min {
            ensure!(
                field(Decoder::new(&info), 13)?.u64()? == required,
                "minimum PIN length mismatch"
            );
        }
        client.pin(pin, false)?;
    } else {
        client.pin(pin, true)?;
        if always.is_some() || min.is_some() {
            let token = client.pin(pin, false)?;
            if let Some(value) = always
                && option(&info, "alwaysUv")? != value
            {
                client.policy(token.expose(), CONFIG_TOGGLE_ALWAYS_UV, None)?;
            }
            if min.is_some() {
                client.policy(token.expose(), CONFIG_SET_MIN_PIN, min)?;
            }
        }
    }
    Ok(())
}
