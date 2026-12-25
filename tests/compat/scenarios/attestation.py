# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Independent test RP for packed CTAP registrations, including direct ML-DSA issuance."""

from datetime import datetime, timezone
from hashlib import sha256
from os import urandom
from time import monotonic

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from fido2.webauthn import AttestationObject, AuthenticatorData, CollectedClientData

from . import signatures


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


class Ceremony:
    """One local test challenge. Consume it before accepting an RP result."""

    def __init__(self, rp, operation):
        self.origin = "https://" + rp
        self.operation = operation
        self.challenge = urandom(32)

    def client_data(self):
        return CollectedClientData.create(self.operation, self.challenge, self.origin)

    def consume(self, raw):
        challenge, self.challenge = self.challenge, None
        require(challenge is not None, "challenge already spent")
        client = CollectedClientData(raw)
        require(client.type == self.operation, "ceremony type")
        require(client.origin == self.origin and not client.cross_origin, "client origin")
        require(client.challenge == challenge, "ceremony challenge")
        return client.hash


def _issued(leaf, issuer, aaguid, revoked):
    # This fixture pins one external CA directly. It accepts no intermediate CAs.
    now = datetime.now(timezone.utc)
    for cert, is_ca in ((issuer, True), (leaf, False)):
        require(cert.not_valid_before_utc <= now <= cert.not_valid_after_utc, "certificate lifetime")
        require(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca == is_ca,
                "CA constraint")
        for ext in cert.extensions:
            if isinstance(ext.value, x509.KeyUsage):
                require(ext.value.key_cert_sign if is_ca else ext.value.digital_signature,
                        "certificate usage")
            elif ext.oid == x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4") and not is_ca:
                require(not ext.critical and ext.value.value == b"\x04\x10" + aaguid, "AAGUID")
            elif ext.critical:
                require(isinstance(ext.value, x509.BasicConstraints), "unsupported critical extension")
    require(leaf.version == x509.Version.v3, "certificate version")
    require(leaf.signature_algorithm_oid.dotted_string == "2.16.840.1.101.3.4.3.17",
            "issuer signature algorithm")
    for field in (x509.NameOID.COUNTRY_NAME, x509.NameOID.ORGANIZATION_NAME,
                  x509.NameOID.COMMON_NAME, x509.NameOID.ORGANIZATIONAL_UNIT_NAME):
        attrs = leaf.subject.get_attributes_for_oid(field)
        require(len(attrs) == 1 and attrs[0].value, "packed subject")
    require(attrs[0].value == "Authenticator Attestation", "packed organizational unit")
    require(isinstance(issuer.public_key(), mldsa.MLDSA44PublicKey), "issuer algorithm")
    leaf.verify_directly_issued_by(issuer)
    require(leaf.serial_number not in revoked, "revoked certificate")


def registration(rp, client_hash, alg, fmt, auth_data, stmt, *, policy, issuer=None, uv=False,
                 revoked=frozenset()):
    """Check a CTAP response against the caller's challenge, RP and explicit policy."""
    require(len(client_hash) == 32, "client data hash")
    data = AuthenticatorData(auth_data)
    require(data.rp_id_hash == sha256(rp.encode()).digest(), "registration RP")
    require(data.is_user_present() and (not uv or data.is_user_verified()), "registration flags")
    cred = data.credential_data
    require(cred and cred.public_key[3] == alg, "credential algorithm")
    require(policy in ("none", "basic", "self", "issued"), "unknown attestation policy")
    require((issuer is not None) == (policy == "issued"), "issuer policy")
    if policy == "none":
        require(fmt == "none" and stmt == {}, "expected none")
        return cred
    require(fmt == "packed", "expected packed")
    signed = bytes(data) + client_hash
    if policy == "self":
        require(set(stmt) == {"alg", "sig"} and stmt["alg"] == alg, "self algorithm or fields")
        signatures.checked(cred.public_key, signed, stmt["sig"])
        return cred
    require(set(stmt) == {"alg", "sig", "x5c"} and isinstance(stmt["x5c"], list)
            and len(stmt["x5c"]) == 1, "expected one leaf")
    leaf = x509.load_der_x509_certificate(stmt["x5c"][0])
    key = leaf.public_key()
    if policy == "basic":
        require(stmt["alg"] == -7 and isinstance(key, ec.EllipticCurvePublicKey)
                and isinstance(key.curve, ec.SECP256R1), "basic algorithm")
        key.verify(stmt["sig"], signed, ec.ECDSA(hashes.SHA256()))
        leaf.verify_directly_issued_by(leaf)
    else:
        require(stmt["alg"] == -48 and isinstance(key, mldsa.MLDSA44PublicKey), "issued algorithm")
        _issued(leaf, issuer, bytes(cred.aaguid), revoked)
        key.verify(stmt["sig"], signed)
    return cred


class RelyingParty:
    """A disposable, single-account registration and login. No emulator dependency."""

    def __init__(self, rp, alg, policy, *, issuer=None, uv=False, revoked=frozenset()):
        self.rp, self.alg, self.policy = rp, alg, policy
        self.issuer, self.uv, self.revoked = issuer, uv, revoked
        self.create = Ceremony(rp, "webauthn.create")
        self.credential = self.login = None
        self.authenticated = False

    def register(self, client, fmt, auth_data, stmt, *, raw_id=None):
        client_hash = self.create.consume(client)
        cred = registration(self.rp, client_hash, self.alg, fmt, auth_data, stmt,
                            policy=self.policy, issuer=self.issuer, uv=self.uv, revoked=self.revoked)
        require(raw_id is None or raw_id == cred.credential_id, "registration id")
        self.credential = cred
        self.login = Ceremony(self.rp, "webauthn.get")
        return cred

    def register_webauthn(self, client_data_json, raw_id, attestation_object):
        obj = AttestationObject(attestation_object)
        require(isinstance(raw_id, bytes) and raw_id, "missing registration id")
        return self.register(client_data_json, obj.fmt, obj.auth_data, obj.att_stmt, raw_id=raw_id)

    def authenticate(self, client, raw_id, auth_data, signature):
        require(self.credential is not None, "no registered credential")
        client_hash = self.login.consume(client)
        require(raw_id == self.credential.credential_id, "assertion id")
        auth = AuthenticatorData(auth_data)
        require(auth.rp_id_hash == sha256(self.rp.encode()).digest() and auth.is_user_present(),
                "login RP/UP")
        require(not self.uv or auth.is_user_verified(), "login UV")
        require(auth.credential_data is None, "unexpected attested data")
        signatures.checked(self.credential.public_key, bytes(auth) + client_hash, signature)
        self.authenticated = True


def roundtrip(call, rp, alg, policy, *, resident=True, issuer=None, enterprise=None, authorize=None,
              expect_unlisted=False, formats=None):
    """Use a CTAP adapter returning the exact success payload, including its status."""
    from fido2 import cbor

    server = RelyingParty(rp, alg, policy, issuer=issuer, uv=bool(authorize))
    client = server.create.client_data()
    request = {1: client.hash, 2: {"id": rp}, 3: {"id": urandom(16), "name": "attestation"},
               4: [{"alg": alg, "type": "public-key"}], 7: {"rk": resident}}
    if formats is not None:
        request[11] = list(formats)
    elif policy == "none":
        request[11] = ["none"]
    if enterprise is not None:
        request[10] = enterprise
    if authorize:
        request[8], request[9] = authorize(1, client.hash)
    start = monotonic()
    raw = call(1, request)
    received = monotonic()
    require(raw and raw[0] == 0, f"makeCredential status {raw[:1].hex()}")
    mc = cbor.decode(raw[1:])
    if enterprise is None or expect_unlisted:
        require(4 not in mc, "unsolicited enterprise attestation")
    else:
        require(mc.get(4) is True, "missing enterprise attestation flag")
    cred = server.register(client, mc[1], mc[2], mc[3])
    verified = monotonic()
    client = server.login.client_data()
    request = {1: rp, 2: client.hash, 3: [{"id": cred.credential_id, "type": "public-key"}]}
    if authorize:
        request[6], request[7] = authorize(2, client.hash)
    login_start = monotonic()
    assertion = call(2, request)
    login_received = monotonic()
    require(assertion and assertion[0] == 0, f"getAssertion status {assertion[:1].hex()}")
    ga = cbor.decode(assertion[1:])
    # A single-item allowList lets CTAP omit the credential descriptor.
    raw_id = ga[1]["id"] if 1 in ga else cred.credential_id
    server.authenticate(client, raw_id, ga[2], ga[3])
    login_verified = monotonic()
    return dict(credential=alg, policy=policy, signer=mc[3].get("alg"), registration=len(raw),
                assertion=len(assertion), certificates=[len(v) for v in mc[3].get("x5c", [])],
                issuer_trusted=policy == "issued", uv_required=bool(authorize),
                registered=server.credential is not None, authenticated=server.authenticated,
                registration_ms=round((received - start) * 1000, 2),
                registration_check_ms=round((verified - received) * 1000, 2),
                login_ms=round((login_received - login_start) * 1000, 2),
                login_check_ms=round((login_verified - login_received) * 1000, 2))
