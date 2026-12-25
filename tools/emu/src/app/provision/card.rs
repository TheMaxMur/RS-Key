// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use cfbk_crypto::mac::hmac_sha1;
use cfbk_usb::ccid::{CCID_POWER_ON, HEADER, MAX_CCID_MSG, STATUS_TIMEEXT};

mod options;

struct Card {
    stream: TcpStream,
    seq: u8,
    approval: Option<std::sync::mpsc::Sender<()>>,
}
impl Card {
    fn exchange(&mut self, kind: u8, payload: &[u8]) -> Result<Vec<u8>> {
        let mut header = [0u8; HEADER];
        header[0] = kind;
        header[1..5].copy_from_slice(&u32::try_from(payload.len())?.to_le_bytes());
        self.seq = self.seq.wrapping_add(1);
        header[6] = self.seq;
        self.stream.write_all(&[crate::ccid::OP_CCID])?;
        self.stream
            .write_all(&u32::try_from(payload.len() + HEADER)?.to_be_bytes())?;
        self.stream.write_all(&header)?;
        self.stream.write_all(payload)?;
        let mut approval = self.approval.as_ref();
        loop {
            let mut size = [0; 4];
            self.stream.read_exact(&mut size)?;
            let n = u32::from_be_bytes(size) as usize;
            ensure!((HEADER..=MAX_CCID_MSG).contains(&n), "invalid CCID length");
            self.stream.read_exact(&mut header)?;
            let mut data = vec![0; n - HEADER];
            self.stream.read_exact(&mut data)?;
            ensure!(header[6] == self.seq, "unexpected CCID sequence");
            if header[7] & 0xc0 == STATUS_TIMEEXT {
                // A fresh factory key has just requested physical approval
                // for this write. A subsequent extension gets no second touch.
                if (payload.starts_with(PHY_WRITE)
                    || matches!(payload, [0, 0x1c | 0x10 | 0x01, ..]))
                    && let Some(prompt) = approval.take()
                {
                    prompt.send(())?;
                }
                continue;
            }
            ensure!(header[7] & 0xc0 == 0 && header[9] == 0, "card not ready");
            return Ok(data);
        }
    }
    fn send(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Result<Vec<u8>> {
        let mut apdu = vec![0, ins, p1, p2, u8::try_from(data.len())?];
        apdu.extend(data);
        if matches!(ins, 0xa4 | 0xa3) {
            apdu.push(0)
        }
        let mut request = cfbk_secret::WipeGuard::new(&mut apdu);
        let mut reply = self.exchange(0x6f, &request)?;
        request.fill(0);
        ensure!(
            reply.ends_with(&[0x90, 0]),
            "card refused instruction {ins:02x}"
        );
        reply.truncate(reply.len() - 2);
        Ok(reply)
    }
}
fn field(mut input: &[u8], tag: u8) -> Result<&[u8]> {
    while let [key, len, rest @ ..] = input {
        let (data, tail) = rest
            .split_at_checked(*len as usize)
            .context("invalid OATH field")?;
        if *key == tag {
            return Ok(data);
        }
        input = tail;
    }
    bail!("missing OATH field")
}
fn oath(card: &mut Card, pass: &str, verify: bool) -> Result<()> {
    let reply = card.send(0xa4, 4, 0, &[0xa0, 0, 0, 5, 0x27, 0x21, 1])?;
    let mut key = Secret::<[u8; 16]>::zeroed();
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(
        pass.as_bytes(),
        field(&reply, 0x71)?,
        1000,
        key.expose_mut(),
    );
    let mut challenge = [0; 8];
    getrandom::fill(&mut challenge).map_err(|_| anyhow::anyhow!("system RNG unavailable"))?;
    let proof = hmac_sha1(key.expose(), &challenge);
    if verify {
        let response = hmac_sha1(key.expose(), field(&reply, 0x74)?);
        let data = [&[0x75, 20][..], &response, &[0x74, 8], &challenge].concat();
        let reply = card.send(0xa3, 0, 0, &data)?;
        ensure!(field(&reply, 0x75)? == proof, "OATH setup not confirmed");
    } else {
        let mut data = [
            &[0x73, 17, 1][..],
            key.expose(),
            &[0x74, 8],
            &challenge,
            &[0x75, 20],
            &proof,
        ]
        .concat();
        card.send(3, 0, 0, &cfbk_secret::WipeGuard::new(&mut data))?;
    }
    Ok(())
}
const PHY_WRITE: &[u8] = &[0x80, 0x1c, 1, 0];

fn configure_phy(card: &mut Card, phy: &cfbk_phy::PhyData, verify: bool) -> Result<()> {
    card.send(0xa4, 4, 0, cfbk_rescue::RESCUE_AID)?;
    let mut raw = [0; cfbk_phy::PHY_MAX_SIZE];
    let len = phy.serialize(&mut raw).context("invalid device settings")?;
    if !verify {
        let mut frame = PHY_WRITE.to_vec();
        frame.push(u8::try_from(len)?);
        frame.extend_from_slice(&raw[..len]);
        frame.push(0);
        let reply = card.exchange(0x6f, &frame)?;
        ensure!(reply.ends_with(&[0x90, 0]), "device refused PHY settings");
    }
    let reply = card.exchange(0x6f, &[0x80, 0x1e, 1, 0, 0])?;
    let value = reply
        .strip_suffix(&[0x90, 0])
        .context("cannot read device settings")?;
    let stored = cfbk_phy::PhyData::parse(value);
    ensure!(
        stored.overlay(&raw[..len]) == stored,
        "device settings differ after write"
    );
    Ok(())
}

pub fn configure(
    stream: TcpStream,
    settings: &Value,
    phy: &cfbk_phy::PhyData,
    verify: bool,
    approval: Option<std::sync::mpsc::Sender<()>>,
) -> Result<()> {
    let mut card = Card {
        stream,
        seq: 0,
        approval,
    };
    card.exchange(CCID_POWER_ON, &[])?;
    if phy != &cfbk_phy::PhyData::default() {
        configure_phy(&mut card, phy, verify)?;
    }
    for (app, aid, fields) in [
        (
            "piv",
            &[0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0][..],
            [("pin", 0x80), ("puk", 0x81)],
        ),
        (
            "openpgp",
            &[0xd2, 0x76, 0, 1, 0x24, 1][..],
            [("user_pin", 0x81), ("admin_pin", 0x83)],
        ),
    ] {
        if settings.get(app).is_none() {
            continue;
        }
        card.send(0xa4, 4, 0, aid)?;
        for (field, reference) in fields {
            let Some(pin) = settings[app][field].as_str() else {
                continue;
            };
            let mut new = pin.as_bytes().to_vec();
            let mut old = if matches!(field, "puk" | "admin_pin") {
                b"12345678".to_vec()
            } else {
                b"123456".to_vec()
            };
            if app == "piv" {
                ensure!(new.len() <= 8, "invalid PIV length");
                old.resize(8, 0xff);
                new.resize(8, 0xff);
            }
            let new = cfbk_secret::WipeGuard::new(&mut new);
            if !verify {
                old.extend_from_slice(&new);
                card.send(0x24, 0, reference, &cfbk_secret::WipeGuard::new(&mut old))?;
            } else if field != "puk" {
                card.send(0x20, 0, reference, &new)?;
            }
        }
    }
    if let Some(pass) = settings["oath"]["password"].as_str() {
        oath(&mut card, pass, verify)?;
    }
    options::configure(&mut card, settings, verify)?;
    Ok(())
}
