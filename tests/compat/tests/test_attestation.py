# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

from hashlib import sha256
from pathlib import Path
import sys

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa
from fido2 import cbor

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scenarios.attestation import Ceremony, RelyingParty, registration

RP = "rp.example.org"
CDH = bytes(range(32))


@pytest.mark.parametrize("algorithm,kind", [
    (-48, mldsa.MLDSA44PrivateKey), (-49, mldsa.MLDSA65PrivateKey), (-50, mldsa.MLDSA87PrivateKey)])
def test_self_policy_and_challenge(algorithm, kind):
    signer = kind.generate()
    pub = {1: 7, 3: algorithm, -1: signer.public_key().public_bytes_raw()}
    data = sha256(RP.encode()).digest() + b"\x41" + bytes(20) + b"\x00\x01x" + cbor.encode(pub)
    statement = {"alg": algorithm, "sig": signer.sign(data + CDH)}

    def check(fmt="packed", stmt=statement, *, rp=RP, cdh=CDH, auth=data, policy="self", uv=False):
        return registration(rp, cdh, algorithm, fmt, auth, stmt, policy=policy, uv=uv)

    assert check().credential_id == b"x"
    assert check("none", {}, policy="none").credential_id == b"x"
    with pytest.raises(ValueError, match="expected packed"):
        check("none", {})
    with pytest.raises(ValueError, match="issuer policy"):
        check(policy="issued")
    with pytest.raises(ValueError, match="registration RP"):
        check(rp="other.example.org")
    with pytest.raises(ValueError, match="registration flags"):
        check(uv=True)
    for wrong in [dict(statement, alg=-7), dict(statement, x5c=[])]:
        with pytest.raises(ValueError, match="self algorithm"):
            check(stmt=wrong)
    with pytest.raises(InvalidSignature):
        check(cdh=bytes(32))
    with pytest.raises(InvalidSignature):
        check(auth=data[:33] + b"\x01" + data[34:])


@pytest.mark.parametrize("change,reason", [
    ({"origin": "https://other.example"}, "client origin"),
    ({"cross_origin": True}, "client origin"),
    ({"type": "webauthn.get"}, "ceremony type"),
    ({"challenge": bytes(32)}, "ceremony challenge"),
])
def test_rp_consumes_even_a_failed_challenge(change, reason):
    from fido2.webauthn import CollectedClientData

    pending = Ceremony(RP, "webauthn.create")
    good = pending.client_data()
    data = dict(type=pending.operation, challenge=pending.challenge, origin=pending.origin)
    with pytest.raises(ValueError, match=reason):
        pending.consume(CollectedClientData.create(**(data | change)))
    with pytest.raises(ValueError, match="already spent"):
        pending.consume(good)


def test_direct_issuer_rejects_bad_constraints_wrong_root_and_revoked_leaf():
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding

    ca = mldsa.MLDSA44PrivateKey.generate()
    device = mldsa.MLDSA44PrivateKey.generate()
    credential = mldsa.MLDSA44PrivateKey.generate()
    pub = {1: 7, 3: -48, -1: credential.public_key().public_bytes_raw()}
    data = sha256(RP.encode()).digest() + b"\x41" + bytes(20) + b"\x00\x01x" + cbor.encode(pub)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test CA")])
    now = datetime.now(timezone.utc)

    def issue(key, *, root=False, expired=False, identifier=None, ca_bit=False):
        subject = name if root else x509.Name([
            x509.NameAttribute(x509.NameOID.COUNTRY_NAME, "XX"),
            x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "Test"),
            x509.NameAttribute(x509.NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
            x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test key"),
        ])
        end = now + timedelta(hours=-1 if expired else 1)
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(name)
                   .serial_number(1 if root else 2).public_key(key.public_key())
                   .not_valid_before(now - timedelta(days=1)).not_valid_after(end)
                   .add_extension(x509.BasicConstraints(root or ca_bit, None), True))
        if identifier is not None:
            oid = x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")
            builder = builder.add_extension(x509.UnrecognizedExtension(oid, b"\x04\x10" + identifier), False)
        return builder.sign(key if root else ca, None)

    root = issue(ca, root=True)
    leaf = issue(device, identifier=bytes(16))
    sig = device.sign(data + CDH)

    def verify(cert=leaf, issuer=root, signature=sig, revoked=frozenset()):
        stmt = {"alg": -48, "sig": signature, "x5c": [cert.public_bytes(Encoding.DER)]}
        return registration(RP, CDH, -48, "packed", data, stmt, issuer=issuer, policy="issued",
                            revoked=revoked)

    assert verify().credential_id == b"x"
    with pytest.raises(InvalidSignature):
        verify(issuer=issue(mldsa.MLDSA44PrivateKey.generate(), root=True))
    with pytest.raises(InvalidSignature):
        verify(signature=credential.sign(data + CDH))
    with pytest.raises(ValueError, match="revoked certificate"):
        verify(revoked={leaf.serial_number})
    with pytest.raises(ValueError, match="CA constraint"):
        verify(issue(device, ca_bit=True))
    with pytest.raises(ValueError, match="certificate lifetime"):
        verify(issue(device, expired=True))
    with pytest.raises(ValueError, match="AAGUID"):
        verify(issue(device, identifier=bytes(range(16))))


@pytest.mark.parametrize("failure", ["wrong signer", "wrong id", "wrong login", "no UV", None])
def test_webauthn_bytes_are_checked_before_publishing_a_credential_or_session(failure):
    rp = RelyingParty(RP, -48, "self", uv=True)
    signer = mldsa.MLDSA44PrivateKey.generate()
    pub = {1: 7, 3: -48, -1: signer.public_key().public_bytes_raw()}
    digest = sha256(RP.encode()).digest()
    data = digest + b"\x45" + bytes(20) + b"\x00\x01x" + cbor.encode(pub)
    client = rp.create.client_data()
    signing = mldsa.MLDSA44PrivateKey.generate() if failure == "wrong signer" else signer
    stmt = {"alg": -48, "sig": signing.sign(data + client.hash)}
    obj = cbor.encode({"fmt": "packed", "authData": data, "attStmt": stmt})
    if failure in ("wrong signer", "wrong id"):
        with pytest.raises(InvalidSignature if failure == "wrong signer" else ValueError):
            rp.register_webauthn(bytes(client), b"y" if failure == "wrong id" else b"x", obj)
        assert rp.credential is None and rp.login is None and not rp.authenticated
        with pytest.raises(ValueError, match="no registered"):
            rp.authenticate(b"", b"x", b"", b"")
        return
    rp.register_webauthn(bytes(client), b"x", obj)
    assert rp.credential.credential_id == b"x" and not rp.authenticated
    login = rp.login.client_data()
    auth = digest + (b"\x01" if failure == "no UV" else b"\x05") + bytes(4)
    sig = signer.sign(auth + (bytes(32) if failure == "wrong login" else login.hash))
    if failure:
        with pytest.raises(InvalidSignature if failure == "wrong login" else ValueError):
            rp.authenticate(bytes(login), b"x", auth, sig)
        assert not rp.authenticated
    else:
        rp.authenticate(bytes(login), b"x", auth, sig)
        assert rp.authenticated
    with pytest.raises(ValueError, match="already spent"):
        rp.authenticate(bytes(login), b"x", auth, sig)
