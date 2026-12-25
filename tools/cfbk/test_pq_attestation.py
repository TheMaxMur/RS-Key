# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Public ML-DSA enrollment files and split writes. No device discovery."""

from argparse import Namespace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import os

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import Encoding
import pytest

from cfbk import pq_attestation as pq


def test_request_requires_possession_and_binds_the_original_challenge(monkeypatch, capsys):
    key = mldsa.MLDSA44PrivateKey.generate()
    pk = key.public_key().public_bytes_raw()
    challenge = os.urandom(32)
    proof = key.sign(b"\x52\x53\x2d\x4b\x65\x79 ML-DSA-44 enrollment v1\x00" + challenge + sha256(pk).digest())
    monkeypatch.setattr(pq, "_command", lambda *args: {1: pk, 2: proof})
    assert pq.request(None, None, None, challenge) == {1: pk, 2: proof, 3: challenge}
    with pytest.raises(SystemExit):
        pq.request(None, None, None, os.urandom(32))
    assert "invalid ML-DSA proof" in capsys.readouterr().err


def test_install_binds_both_fragments_and_rejects_bad_sizes_before_writing(monkeypatch):
    commands = []
    monkeypatch.setattr(pq, "_command", lambda *args: commands.append(args[3:5]))
    for size in (0, 2048, 4045):
        with pytest.raises(SystemExit):
            pq.install(None, None, None, bytes(size))
    assert not commands
    der = os.urandom(4044)
    digest = sha256(der).digest()
    pq.install(None, None, None, der)
    assert commands == [(0x11, {1: digest, 2: der[:2048]}), (0x12, {1: digest, 2: der[2048:]})]


def test_leaf_loading_refuses_ca_or_multiple_certificates(tmp_path):
    key = mldsa.MLDSA44PrivateKey.generate()
    today = datetime.now(timezone.utc)
    subject = x509.Name([
        x509.NameAttribute(x509.NameOID.COUNTRY_NAME, "XX"),
        x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "Test"),
        x509.NameAttribute(x509.NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
        x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test key"),
    ])
    base = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .serial_number(1).public_key(key.public_key()).not_valid_before(today)
            .not_valid_after(today + timedelta(days=1)))
    leaf = base.add_extension(x509.BasicConstraints(False, None), True).sign(key, None)
    root = base.add_extension(x509.BasicConstraints(True, None), True).sign(key, None)
    path = tmp_path / "device.pem"
    for encoding in (Encoding.PEM, Encoding.DER):
        path.write_bytes(leaf.public_bytes(encoding))
        assert pq.load_leaf(path) == leaf.public_bytes(Encoding.DER)
    for data in (root.public_bytes(Encoding.DER), leaf.public_bytes(Encoding.PEM) * 2, b"bad"):
        path.write_bytes(data)
        with pytest.raises(SystemExit):
            pq.load_leaf(path)


@pytest.mark.parametrize("problem", ["C", "O", "OU", "CN", "duplicate", "blank", "wrong-ou", "expired"])
def test_invalid_replacement_never_starts_enrollment(tmp_path, monkeypatch, problem):
    from cfbk import common

    fields = {
        "C": (x509.NameOID.COUNTRY_NAME, "DE"),
        "O": (x509.NameOID.ORGANIZATION_NAME, "Test"),
        "OU": (x509.NameOID.ORGANIZATIONAL_UNIT_NAME,
               "Test" if problem == "wrong-ou" else "Authenticator Attestation"),
        "CN": (x509.NameOID.COMMON_NAME, " " if problem == "blank" else "Test key"),
    }
    subject = x509.Name([x509.NameAttribute(*attr) for name, attr in fields.items() if name != problem])
    if problem == "duplicate":
        subject = x509.Name([*subject, x509.NameAttribute(x509.NameOID.COMMON_NAME, "Second")])
    key = mldsa.MLDSA44PrivateKey.generate()
    now = datetime.now(timezone.utc)
    leaf = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .serial_number(1).public_key(key.public_key()).not_valid_before(now - timedelta(days=2))
            .not_valid_after(now + timedelta(days=-1 if problem == "expired" else 1))
            .add_extension(x509.BasicConstraints(False, None), True).sign(key, None))
    path = tmp_path / "replacement.der"
    path.write_bytes(leaf.public_bytes(Encoding.DER))
    monkeypatch.setattr(common, "connect_fido", lambda **kw: pytest.fail("opened device"))
    with pytest.raises(SystemExit):
        pq.manage(Namespace(pq_cmd="install", cert=path))
