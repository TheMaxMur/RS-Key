# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Exercise a fresh, export-only emulator. Never discover or open a host HID device."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import Encoding
from fido2.ctap import CtapError
from fido2.ctap2 import ClientPin, Config, Ctap2
from fido2.hid import CAPABILITY
from cfb_key import Emulator
from cfbk import pq_attestation as pq
from cfbk.backup import _vendor
from cfbk.fido import CONFIG_EA_RPIDS
from cfbk.lock import _config_vendor

from .attestation import require, roundtrip
from .emulated_hid import Key
from .signatures import COMPOSITE, MLDSA

LISTED = "listed.example"
PIN = "12345678"  # Disposable emulator only.


class Client:
    """Expose the same USB/IP endpoint to python-fido2 and the cfbk HID helpers."""

    capabilities = CAPABILITY.CBOR

    def __init__(self, key):
        self.key = key

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        return self.key.exchange(0x80 | cmd, data)

    def write(self, data):
        require(len(data) == 65 and data[0] == 0, "HID report ID")
        self.key.transfer(self.key.ep_out, data=data[1:])
        return len(data)

    def read(self, length, timeout_ms):
        self.key.socket.settimeout(timeout_ms / 1000)
        return self.key.transfer(self.key.ep_in, length=length)


def issue(client, cid):
    # This one-shot issuer trusts only the fresh in-process test enrollment.
    challenge = os.urandom(32)
    proof = pq.request(client, cid, PIN, challenge)
    pk = mldsa.MLDSA44PublicKey.from_public_bytes(proof[1])
    require(proof[3] == challenge, "issuer challenge")
    pk.verify(proof[2], b"\x52\x53\x2d\x4b\x65\x79 ML-DSA-44 enrollment v1\x00" + challenge + sha256(proof[1]).digest())
    ca = mldsa.MLDSA44PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "cfb-Key Test")])
    subject = x509.Name([
        x509.NameAttribute(x509.NameOID.COUNTRY_NAME, "XX"),
        x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "cfb-Key"),
        x509.NameAttribute(x509.NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
        x509.NameAttribute(x509.NameOID.COMMON_NAME, "cfb-Key"),
    ])
    now = datetime.now(timezone.utc)

    def certificate(subject, public_key, is_ca):
        constraints = x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None)
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(name)
                .public_key(public_key).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=2)).not_valid_after(now + timedelta(days=1))
                .add_extension(constraints, critical=True).sign(ca, None))

    root = certificate(name, ca.public_key(), True)
    leaf = certificate(subject, pk, False)
    leaf.verify_directly_issued_by(root)
    pq.install(client, cid, PIN, leaf.public_bytes(Encoding.DER))
    return root


def enterprise(key, algorithms, extended):
    client, cid = Client(key), key.cid
    status = {1: pq.STATUS}
    require(_vendor(client, cid, status) == (0, {1: False}), "unexpected initial identity")
    disabled = key(1, {1: os.urandom(32), 2: {"id": LISTED}, 3: {"id": os.urandom(16)},
                       4: [{"alg": -7, "type": "public-key"}], 10: 1})
    require(disabled == b"\x02", "disabled enterprise attestation must reject the request")
    ClientPin(Ctap2(client)).set_pin(PIN)
    ctap = Ctap2(client)
    pin = ClientPin(ctap)
    try:
        pin.get_pin_token(PIN + "9", permissions=ClientPin.PERMISSION.AUTHENTICATOR_CFG)
    except CtapError as error:
        require(error.code == CtapError.ERR.PIN_INVALID, "wrong reason for PIN refusal")
    else:
        raise AssertionError("incorrect PIN accepted")
    token = pin.get_pin_token(PIN, permissions=ClientPin.PERMISSION.AUTHENTICATOR_CFG)
    Config(ctap, pin.protocol, token).enable_enterprise_attestation()
    require(_config_vendor(client, cid, PIN, CONFIG_EA_RPIDS, rp_ids=[LISTED]) == 0, "RP allowlist")
    # A fresh key has no organization identity. Authorized EA still supplies the device certificate.
    print(json.dumps(roundtrip(key, LISTED, -7, "basic", resident=False,
                               enterprise=1, formats=["none"])), flush=True)
    root = issue(client, cid)
    require(_vendor(client, cid, status) == (0, {1: True}), "missing identity")

    def verify(rp=LISTED, alg=-7, level=1, policy="issued", issuer=root, formats=None):
        result = roundtrip(key, rp, alg, policy, resident=False, issuer=issuer, enterprise=level,
                           formats=formats, expect_unlisted=rp != LISTED and level == 1)
        print(json.dumps(result), flush=True)

    verify()
    for alg in (-7, -48):
        verify("other.example", alg=alg, policy="basic", issuer=None)
    verify("other.example", level=2)
    verify(formats=["none"])
    verify("other.example", level=1, policy="none", issuer=None)
    verify(alg=-48, level=None, policy="self", issuer=None, formats=["none", "packed"])
    verify(alg=-48, level=None, policy="none", issuer=None)
    if extended:
        for alg in algorithms:
            verify(alg=alg)
    else:
        response = key(1, {1: os.urandom(32), 2: {"id": LISTED}, 3: {"id": os.urandom(16)},
                           4: [{"alg": -48, "type": "public-key"}], 10: 1})
        require(response == b"\x15", "expected CTAP2_ERR_LIMIT_EXCEEDED")

    def authorize(command, client_hash):
        permission = (ClientPin.PERMISSION.MAKE_CREDENTIAL if command == 1
                      else ClientPin.PERMISSION.GET_ASSERTION)
        token = pin.get_pin_token(PIN, permissions=permission, permissions_rpid=LISTED)
        return pin.protocol.authenticate(token, client_hash), pin.protocol.VERSION

    result = roundtrip(key, LISTED, -48 if extended else -7, "issued",
                       issuer=root, enterprise=1, authorize=authorize)
    print(json.dumps(result), flush=True)
    replacement = issue(client, cid)
    verify(issuer=replacement)
    try:
        verify(issuer=root)
    except InvalidSignature:
        pass
    else:
        raise AssertionError("previous root accepted the replacement identity")
    pq._command(client, cid, PIN, pq.CLEAR, None, "clear both PQ slots")
    require(_vendor(client, cid, status) == (0, {1: False}), "identity survived clear")
    verify(policy="basic", issuer=None)


def display_registration(device, info):
    first = device.wait_for_prompt()
    device.selection("onboarding").choose("skip", request=first.request)
    with Key(info.export_port) as key, ThreadPoolExecutor(1) as pool:
        result = pool.submit(roundtrip, key, LISTED, -48, "self")
        for purpose in ("save", "hold"):
            prompt = device.wait_for_prompt("confirmation", timeout=60)
            require(prompt.purpose == purpose, "unexpected display confirmation")
            device.confirmation(purpose).approve(request=prompt.request)
        print(json.dumps(result.result(timeout=90)), flush=True)


def verified_display_registration(key, pin):
    client = Client(key)
    ctap = Ctap2(client)
    require(not ctap.info.options["uv"] and not ctap.info.options["clientPin"],
            "unlock alone must not grant FIDO UV")
    ClientPin(ctap).set_pin(pin)
    ctap = Ctap2(client)
    require(ctap.info.options["uv"] and ctap.info.options["clientPin"], "FIDO PIN not configured")
    auth = ClientPin(ctap)
    try:
        auth.get_uv_token(ClientPin.PERMISSION.GET_ASSERTION, LISTED)
    except CtapError as error:
        require(error.code == CtapError.ERR.OPERATION_DENIED, "expected refusal of on-device UV")
    else:
        raise AssertionError("UV token granted after refusal")

    def authorize(command, client_hash):
        permission = (ClientPin.PERMISSION.MAKE_CREDENTIAL if command == 1
                      else ClientPin.PERMISSION.GET_ASSERTION)
        token = auth.get_uv_token(permission, LISTED)
        return auth.protocol.authenticate(token, client_hash), auth.protocol.VERSION

    return roundtrip(key, LISTED, -48, "self", authorize=authorize)


def display_uv(options):
    # The unlock PIN belongs only to the screen. Client PIN drives the subsequent UV prompts.
    random = secrets.SystemRandom()
    unlock = "".join(random.sample("0123456789", 8))
    pin = "".join(random.sample("0123456789", 7))
    with TemporaryDirectory() as tmp:
        profile = Path(tmp) / "screen.toml"
        profile.write_text(f'version = 1\n[device]\npin = "{unlock}"\n')
        with Emulator(**options, profile=profile, offline=True, export_only=True, timeout=900) as device:
            first = device.wait_for_prompt("pin")
            require(first.purpose == "unlock", "expected a locked screen")
            device.enter_pin(first.request, unlock)
            with Key(device.status().export_port) as key, ThreadPoolExecutor(1) as pool:
                result = pool.submit(verified_display_registration, key, pin)
                seen = {first.request}
                deadline = monotonic() + 360
                attempts = 0
                while not result.done():
                    if monotonic() >= deadline:
                        raise TimeoutError("on-device UV")
                    prompt = device.prompt()
                    if not prompt or prompt.request in seen:
                        sleep(0.1)
                        continue
                    seen.add(prompt.request)
                    if prompt.kind == "confirmation" and prompt.purpose in ("hold", "save"):
                        device.confirmation(prompt.purpose).approve(request=prompt.request)
                    elif prompt.kind == "pin" and prompt.purpose == "fido":
                        if attempts == 0:
                            device.deny(prompt.request)
                        else:
                            require(attempts < 3, "unexpected retry")
                            device.enter_pin(prompt.request, pin)
                        attempts += 1
                    else:
                        raise AssertionError("unexpected panel request")
                verified = result.result()
                require(attempts == 3, "expected refusal and two fresh FIDO verifications")
                print(json.dumps(verified), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=["native", "picoem"], required=True)
    parser.add_argument("--build-id", required=True)
    parser.add_argument("--launcher", default="cfbk-emu")
    parser.add_argument("--cache")
    screen = parser.add_mutually_exclusive_group()
    screen.add_argument("--display", action="store_true", help="skip onboarding and approve on screen")
    screen.add_argument("--display-uv", action="store_true", help="unlock, deny UV, then register and sign in")
    options = vars(parser.parse_args())
    display = options.pop("display")
    if options.pop("display_uv"):
        return display_uv(options)
    with Emulator(**options, offline=True, export_only=True, auto=not display) as device:
        info = device.status()
        features = info.build["enabled"]
        extended = "pqc-long-attestation" in features
        algorithms = list(MLDSA)
        if "composite-pqc" in features:
            algorithms.extend(COMPOSITE)
        if display:
            display_registration(device, info)
            return
        with Key(info.export_port, extended=extended) as key:
            for alg, statement in ((-7, "self"), (-8, "basic")):
                print(json.dumps(roundtrip(key, LISTED, alg, statement)), flush=True)
            for alg in algorithms:
                basic = alg in (-50, -57) and "pqc-self-attestation" not in features
                result = roundtrip(key, LISTED, alg, "basic" if basic else "self")
                print(json.dumps(result), flush=True)
            print(json.dumps(roundtrip(key, LISTED, -48, "none")), flush=True)
            if extended or "pqc-attestation" in features:
                enterprise(key, algorithms, extended)


if __name__ == "__main__":
    main()
