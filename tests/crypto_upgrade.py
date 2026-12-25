#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Keep nonresident credentials across firmware upgrades without resetting a key.

Prepare on the old image, then check the same fixture on each new image. Select
the board with CFBK_TEST_SERIAL. No PIN attempt or applet reset is performed.
"""

import argparse
import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa

from ctaphid import ctaphid_init, decode, enc, find, hid, send_cbor

NO_CREDENTIALS = 0x2E
SILENT_TAG_LEN = 16


def ctap(dev, cid, command, fields=None, status=0):
    payload = bytes([command]) + (enc(fields) if fields is not None else b"")
    response = send_cbor(dev, cid, payload)
    assert response and response[0] == status, f"CTAP {command:#x}: {response[:1].hex()}"
    return decode(response[1:]) if status == 0 and len(response) > 1 else None


def verify(cose, signature, message):
    algorithm = cose[3]
    if algorithm == -7:
        public = ec.EllipticCurvePublicNumbers(
            int.from_bytes(cose[-2], "big"), int.from_bytes(cose[-3], "big"), ec.SECP256R1()
        ).public_key()
        public.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    elif algorithm == -8:
        ed25519.Ed25519PublicKey.from_public_bytes(cose[-2]).verify(signature, message)
    else:
        cls = {-48: mldsa.MLDSA44PublicKey, -49: mldsa.MLDSA65PublicKey, -50: mldsa.MLDSA87PublicKey}[algorithm]
        cls.from_public_bytes(cose[-1]).verify(signature, message)


def check(dev, cid, fixture):
    info = ctap(dev, cid, 4)
    assert info[4].get("clientPin") == fixture["client_pin"], "stored PIN state changed"
    for entry in fixture["credentials"]:
        cose = decode(bytes.fromhex(entry["cose"]))
        credential = bytes.fromhex(entry["id"])
        challenge = hashlib.sha256(b"crypto-upgrade-assertion").digest()
        fields = {1: entry["rp"], 2: challenge, 3: [{"id": credential, "type": "public-key"}]}
        for _ in range(2):
            response = ctap(dev, cid, 2, fields)
            auth, signature = response[2], response[3]
            assert auth[:32] == hashlib.sha256(entry["rp"].encode()).digest()
            assert auth[32] & 1, "user presence missing"
            if entry["counter"]:
                assert int.from_bytes(auth[33:37], "big") > entry["counter"], "signature counter regressed"
            verify(cose, signature, auth + challenge)
            damaged = bytearray(signature)
            damaged[-1] ^= 1
            try:
                verify(cose, bytes(damaged), auth + challenge)
            except InvalidSignature:
                pass
            else:
                raise AssertionError("independent verifier accepted a damaged signature")
        fields[1] = "other-crypto-upgrade.invalid"
        ctap(dev, cid, 2, fields, status=NO_CREDENTIALS)
        fields[1] = entry["rp"]
        damaged = bytearray(credential)
        # Full assertions authenticate the Poly1305 tag before the silent-tag trailer.
        damaged[-SILENT_TAG_LEN - 1] ^= 1
        fields[3] = [{"id": bytes(damaged), "type": "public-key"}]
        ctap(dev, cid, 2, fields, status=NO_CREDENTIALS)
        print(f"PASS: old credential alg={cose[3]}, signatures verified, wrong RP and damaged ID refused", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "check"))
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--bcd", type=lambda value: int(value, 0), required=True)
    args = parser.parse_args()
    device = find()
    assert device is not None, "cfb-Key FIDO device missing"
    assert device["release_number"] == args.bcd, "unexpected firmware build"
    dev = hid.device()
    dev.open_path(device["path"])
    try:
        cid = ctaphid_init(dev)
        if args.mode == "prepare":
            assert not args.fixture.exists(), "refusing to replace the old-image fixture"
            info = ctap(dev, cid, 4)
            algorithms = {item["alg"] for item in info[10]}
            fixture = {"bcd": args.bcd, "serial": device["serial_number"],
                       "client_pin": info[4].get("clientPin"), "credentials": []}
            for algorithm in (-7, -8, -48, -49, -50):
                if algorithm in (-7, -8):
                    assert algorithm in algorithms, f"required algorithm {algorithm} not advertised"
                rp = f"crypto-upgrade-{abs(algorithm)}.invalid"
                response = ctap(dev, cid, 1, {
                    1: hashlib.sha256(b"crypto-upgrade-create").digest(), 2: {"id": rp},
                    3: {"id": b"crypto-upgrade", "name": "crypto-upgrade"},
                    4: [{"alg": algorithm, "type": "public-key"}], 7: {"rk": False},
                })
                auth = response[2]
                size = int.from_bytes(auth[53:55], "big")
                cose = decode(auth[55 + size:])
                assert cose[3] == algorithm
                fixture["credentials"].append({"rp": rp, "id": auth[55:55 + size].hex(),
                    "cose": enc(cose).hex(), "counter": int.from_bytes(auth[33:37], "big")})
            args.fixture.write_text(json.dumps(fixture, indent=2) + "\n")
            args.fixture.chmod(0o600)
        else:
            fixture = json.loads(args.fixture.read_text())
        assert fixture["serial"] == device["serial_number"], "fixture belongs to another board"
        check(dev, cid, fixture)
        print(f"PASS: crypto upgrade fixture {fixture['bcd']:#06x} on {args.bcd:#06x}", flush=True)
    finally:
        dev.close()


if __name__ == "__main__":
    main()
