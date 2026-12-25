# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Host-side MSE channel tests for cfbk.backup (no device, no hidapi).

Run from tools/:  python -m pytest cfbk/test_backup.py

A simulated "device" mirrors the firmware's MSE + EXPORT crypto — ECDH plus, when
the host offers an ML-KEM-768 encapsulation key, an encapsulate and the same
hybrid HKDF the firmware uses. This pins that cfbk derives the very channel key the
device derives (so an exported seed decrypts), and that an ML-KEM-less host still
negotiates the classical P-256 channel. The ML-KEM byte-interop with the
firmware's RustCrypto implementation is pinned separately by cfbk-crypto's
`mlkem_interop_kat`, so a green test here means host ⇄ firmware agree end to end.
"""
import os
import sys
import types

# The transport is fully mocked below, so stub `hid` before importing cfbk.ctaphid
# (it sys.exits at import if hidapi is missing). The fake module is never used.
sys.modules.setdefault("hid", types.ModuleType("hid"))

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from cfbk import backup
from cfbk.backup import MSE_PQ_SALT

mlkem = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mlkem")


def _simulated_device(seed):
    """Return a fake ``backup._vendor`` that plays the firmware's MSE + EXPORT."""
    chan = {}

    def fake_vendor(dev, cid, fields):
        sub = fields[1]
        if sub == backup.VENDOR_MSE:
            host_cose = fields[2][1]
            hx = int.from_bytes(host_cose[-2], "big")
            hy = int.from_bytes(host_cose[-3], "big")
            host_pub = ec.EllipticCurvePublicNumbers(hx, hy, ec.SECP256R1()).public_key()
            dpriv = ec.generate_private_key(ec.SECP256R1())
            z = dpriv.exchange(ec.ECDH(), host_pub)
            dn = dpriv.public_key().public_numbers()
            dx, dy = dn.x.to_bytes(32, "big"), dn.y.to_bytes(32, "big")
            dev_pub = b"\x04" + dx + dy
            resp = {1: {-2: dx, -3: dy}}
            ek = fields[2].get(2)
            if ek is not None:  # host went hybrid → encapsulate and bind both secrets
                ss, ct = mlkem.MLKEM768PublicKey.from_public_bytes(ek).encapsulate()
                chan["key"] = HKDF(algorithm=hashes.SHA256(), length=32, salt=MSE_PQ_SALT,
                                   info=dev_pub + ct).derive(z + ss)
                resp[2] = ct
            else:
                chan["key"] = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"",
                                   info=dev_pub).derive(z)
            chan["aad"] = dev_pub
            return 0, resp
        if sub == backup.EXPORT:
            assert fields[5] == chan["aad"]
            nonce = os.urandom(12)
            sealed = ChaCha20Poly1305(chan["key"]).encrypt(nonce, seed, chan["aad"])
            return 0, {1: nonce + sealed}
        raise AssertionError(f"unexpected subcommand {sub}")

    return fake_vendor


def test_hybrid_channel_roundtrips_seed(monkeypatch):
    # Host offers ML-KEM, device encapsulates: the hybrid key must match so the
    # seed sealed by the device decrypts here.
    seed = bytes(range(32))
    monkeypatch.setattr(backup, "_vendor", _simulated_device(seed))
    assert backup.read_seed(None, None, pin=None) == seed


def test_classical_fallback_when_host_has_no_mlkem(monkeypatch):
    # An ML-KEM-less host sends no encapsulation key; the device follows with the
    # classical channel and the seed still roundtrips.
    seed = bytes(range(1, 33))
    monkeypatch.setattr(backup, "_MLKEM_OK", False)
    monkeypatch.setattr(backup, "_vendor", _simulated_device(seed))
    assert backup.read_seed(None, None, pin=None) == seed


@pytest.mark.parametrize("hybrid", [False, True])
def test_abandoned_channel_is_spent_before_retry(monkeypatch, hybrid):
    seed = bytes(range(32))
    device = _simulated_device(seed)
    requests = []

    def abandoned(dev, cid, fields):
        requests.append(fields)
        if len(requests) == 1:
            return backup.ERR_NOT_ALLOWED, None
        if fields[1] == backup.LOAD:
            assert fields == {1: backup.LOAD}
            return backup.ERR_MISSING_PARAMETER, None
        return device(dev, cid, fields)

    monkeypatch.setattr(backup, "_MLKEM_OK", hybrid)
    monkeypatch.setattr(backup, "_vendor", abandoned)
    assert backup.read_seed(None, None, pin=None) == seed
    assert [request[1] for request in requests] == [
        backup.VENDOR_MSE, backup.LOAD, backup.VENDOR_MSE, backup.EXPORT,
    ]
    assert requests[0] == requests[2]


def test_live_channel_refusal_is_retried_only_once(monkeypatch, capsys):
    requests = []

    def busy(dev, cid, fields):
        requests.append(fields)
        return (backup.ERR_MISSING_PARAMETER if fields[1] == backup.LOAD
                else backup.ERR_NOT_ALLOWED), None

    monkeypatch.setattr(backup, "_vendor", busy)
    with pytest.raises(SystemExit) as stopped:
        backup.mse_handshake(None, None)
    assert stopped.value.code == 1
    assert "MSE channel busy" in capsys.readouterr().err
    assert [request[1] for request in requests] == [
        backup.VENDOR_MSE, backup.LOAD, backup.VENDOR_MSE,
    ]


@pytest.mark.parametrize("status", [
    backup.ERR_MISSING_PARAMETER, backup.ERR_OPERATION_DENIED, backup.ERR_PIN_REQUIRED,
])
def test_other_handshake_failures_do_not_spend_a_channel(monkeypatch, status):
    requests = []

    def refused(dev, cid, fields):
        requests.append(fields)
        return status, None

    monkeypatch.setattr(backup, "_vendor", refused)
    with pytest.raises(SystemExit):
        backup.mse_handshake(None, None)
    assert len(requests) == 1


@pytest.mark.parametrize("status", [
    0, backup.ERR_OPERATION_DENIED, backup.ERR_NOT_ALLOWED, backup.ERR_PIN_REQUIRED,
])
def test_channel_cleanup_failure_is_not_retried(monkeypatch, status):
    requests = []

    def refused(dev, cid, fields):
        requests.append(fields)
        return (backup.ERR_NOT_ALLOWED if len(requests) == 1 else status), None

    monkeypatch.setattr(backup, "_vendor", refused)
    with pytest.raises(SystemExit):
        backup.mse_handshake(None, None)
    assert [request[1] for request in requests] == [backup.VENDOR_MSE, backup.LOAD]


def test_export_token_authenticates_the_mse_public_key(monkeypatch):
    from cryptography.hazmat.primitives import hmac
    token = bytes(range(32))
    monkeypatch.setattr(backup, "_acfg_token", lambda *args: token)
    aad = b"\x04" + bytes(range(64))
    fields = backup._gated(backup.EXPORT, None, None, None, "987654", mse_pub=aad)
    verifier = hmac.HMAC(token, hashes.SHA256())
    verifier.update(backup.PINUV_PREFIX + bytes([backup.CTAP_VENDOR, backup.EXPORT]) + aad)
    verifier.verify(fields[4])
    changed = backup._gated(backup.EXPORT, None, None, None, "987654", mse_pub=aad[:-1] + b"x")
    assert fields[4] != changed[4]
