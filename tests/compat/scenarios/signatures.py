# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Verify public CTAP assertion vectors independently of the Rust signer."""

from base64 import b64decode, b64encode
from hashlib import sha256, sha512

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
from fido2 import cbor
from fido2.cose import CoseKey

# Draft 07, Tables 5 and 6. Keep these labels independent from firmware.
COMPOSITE = {
    -54: (-48, b"COMPSIG-MLDSA44-ECDSA-P256-SHA256", ec.SECP256R1),
    -55: (-49, b"COMPSIG-MLDSA65-ECDSA-P256-SHA512", ec.SECP256R1),
    -56: (-49, b"COMPSIG-MLDSA65-ECDSA-P384-SHA512", ec.SECP384R1),
    -57: (-50, b"COMPSIG-MLDSA87-ECDSA-P384-SHA512", ec.SECP384R1),
    -58: (-48, b"COMPSIG-MLDSA44-Ed25519-SHA512", None),
}
MLDSA = {
    -48: (1312, 2420, mldsa.MLDSA44PublicKey, ML_DSA_44),
    -49: (1952, 3309, mldsa.MLDSA65PublicKey, ML_DSA_65),
    -50: (2592, 4627, mldsa.MLDSA87PublicKey, ML_DSA_87),
}


def verify(key, signed, signature):
    alg = key[3]
    if alg not in MLDSA and alg not in COMPOSITE:
        CoseKey.parse(key).verify(signed, signature)
        return
    if key[1] != 7:
        raise ValueError("expected an AKP public key")
    data = key[-1]
    suite, label, curve = COMPOSITE.get(alg, (alg, b"", None))
    pk_size, sig_size, public, reference = MLDSA[suite]
    if label:
        digest = sha256 if alg == -54 else sha512
        signed = b"CompositeAlgorithmSignatures2025" + label + b"\x00" + digest(signed).digest()
        point, second = data[pk_size:], signature[sig_size:]
        if curve is None:
            ed25519.Ed25519PublicKey.from_public_bytes(point).verify(second, signed)
        else:
            if point[:1] != b"\x04":
                raise ValueError("expected an uncompressed EC point")
            pk = ec.EllipticCurvePublicKey.from_encoded_point(curve(), point)
            ec_hash = hashes.SHA256() if curve is ec.SECP256R1 else hashes.SHA384()
            pk.verify(second, signed, ec.ECDSA(ec_hash))
        data, signature = data[:pk_size], signature[:sig_size]
    if len(data) != pk_size or len(signature) != sig_size:
        raise ValueError("wrong ML-DSA length")
    public.from_public_bytes(data).verify(signature, signed, context=label)
    if not reference.verify(data, signed, signature, ctx=label):
        raise InvalidSignature("dilithium-py rejected the signature")


def checked(key, signed, signature):
    verify(key, signed, signature)
    alg = key[3]
    # Exercise each verifier with the other half left intact.
    for index in ([0, -1] if alg in COMPOSITE else [0]):
        changed = bytearray(signature)
        changed[index] ^= 1
        try:
            verify(key, signed, bytes(changed))
        except InvalidSignature:
            continue
        raise RuntimeError(f"altered signature accepted for {alg}")
    return {"algorithm": alg, "verified": True, "tamper_checks": 2 if alg in COMPOSITE else 1}


def known_answers(cases):
    for alg, (_, label, _) in COMPOSITE.items():
        item = cases[label.decode().removeprefix("COMPSIG-")]
        data, signed, signature = (b64decode(item[field], validate=True)
                                   for field in ("pk", "message", "s"))
        verify({1: 7, 3: alg, -1: data}, signed, signature)
    return list(COMPOSITE)


def vector(key, signed, signature):
    return {name: b64encode(value).decode("ascii") for name, value in (
        ("cose", cbor.encode(dict(key))), ("signed", signed), ("signature", signature))}


def replay(record):
    key, signed, signature = (b64decode(record[name], validate=True)
                              for name in ("cose", "signed", "signature"))
    decoded = cbor.decode(key)
    if not isinstance(decoded, dict) or decoded.get(3) not in (*COMPOSITE, *MLDSA, -7, -8, -35, -36):
        raise ValueError("unsupported COSE public key")
    return checked(decoded, signed, signature)
