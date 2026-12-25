# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Provision the opt-in ML-DSA-44 enterprise signer. Only public material crosses USB."""

from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import sys

from .common import add_pin_arg, die

GENERATE, STAGE, INSTALL, CLEAR, STATUS = range(0x10, 0x15)
FIRST = 2048
MAX_LEAF = 4044
PROOF = b"\x52\x53\x2d\x4b\x65\x79 ML-DSA-44 enrollment v1\x00"


def register(sub):
    group = sub.add_parser("pq", help="manage an ML-DSA-44 enterprise identity")
    commands = group.add_subparsers(dest="pq_cmd", required=True)
    request = commands.add_parser("request", help="generate a pending key and prove possession")
    request.add_argument("--out", type=Path, required=True, help="new public CBOR request file")
    request.add_argument("--challenge", type=Path, required=True, help="32 random bytes from the issuer")
    install = commands.add_parser("install", help="activate the pending key with an issued leaf")
    install.add_argument("--cert", type=Path, required=True, help="ML-DSA-44 leaf in PEM or DER")
    clear = commands.add_parser("clear", help="remove active and pending PQ identities")
    for command in (request, install, clear):
        add_pin_arg(command)
    commands.add_parser("status", help="check for an installed PQ certificate")
    group.set_defaults(func=manage)


def _command(dev, cid, pin, subcommand, params, action):
    from .backup import _die_pin_required, _die_touch_denied, _gated, _vendor, mse_handshake

    mse_handshake(dev, cid)
    fields = _gated(subcommand, params, dev, cid, pin)
    print(f"Confirm on the key to {action}.", file=sys.stderr)
    status, result = _vendor(dev, cid, fields)
    _die_pin_required(status)
    _die_touch_denied(status)
    if status:
        die(f"could not {action} (CTAP {status:#04x})")
    return result


def request(dev, cid, pin, challenge):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey

    if len(challenge) != 32:
        die("the issuer challenge must be exactly 32 bytes")
    response = _command(dev, cid, pin, GENERATE, {1: challenge}, "generate a pending PQ key")
    try:
        pk, proof = response[1], response[2]
        MLDSA44PublicKey.from_public_bytes(pk).verify(proof, PROOF + challenge + sha256(pk).digest())
    except (InvalidSignature, ValueError, TypeError, KeyError, IndexError) as error:
        die(f"invalid ML-DSA proof of possession ({type(error).__name__})")
    return {1: pk, 2: proof, 3: challenge}


def install(dev, cid, pin, der):
    digest = sha256(der).digest()
    if not FIRST < len(der) <= MAX_LEAF:
        die(f"expected a single ML-DSA-44 leaf of {FIRST + 1} to {MAX_LEAF} bytes")
    _command(dev, cid, pin, STAGE, {1: digest, 2: der[:FIRST]}, "stage the certificate")
    _command(dev, cid, pin, INSTALL, {1: digest, 2: der[FIRST:]}, "replace the PQ identity")


def _read(path):
    try:
        return path.read_bytes()
    except OSError as error:
        die(f"cannot read {path} ({error.strerror})")


def load_leaf(path):
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding

    data = _read(path)
    try:
        if b"-----BEGIN" in data:
            leaf, = x509.load_pem_x509_certificates(data)
        else:
            leaf = x509.load_der_x509_certificate(data)
        if not isinstance(leaf.public_key(), MLDSA44PublicKey):
            die("expected an ML-DSA-44 subject key")
        if leaf.signature_algorithm_oid.dotted_string != "2.16.840.1.101.3.4.3.17":
            die("expected an ML-DSA-44 issuer signature")
        if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            die("the device certificate must have CA=false")
        if not leaf.not_valid_before_utc <= datetime.now(timezone.utc) <= leaf.not_valid_after_utc:
            die("the attestation certificate is outside its validity period")
        # A successful rotation retires the previous signer. Check the packed
        # subject before asking the operator to stage a replacement.
        for field, oid in (("C", x509.NameOID.COUNTRY_NAME), ("O", x509.NameOID.ORGANIZATION_NAME),
                           ("CN", x509.NameOID.COMMON_NAME), ("OU", x509.NameOID.ORGANIZATIONAL_UNIT_NAME)):
            attrs = leaf.subject.get_attributes_for_oid(oid)
            if len(attrs) != 1 or not attrs[0].value.strip():
                die(f"expected exactly one nonempty subject {field} in the attestation certificate")
            if field == "OU" and attrs[0].value != "Authenticator Attestation":
                die("expected the Authenticator Attestation organizational unit")
    except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension, UnsupportedAlgorithm) as error:
        die(f"invalid attestation certificate ({error})")
    return leaf.public_bytes(Encoding.DER)


def manage(args):
    from . import ctaphid
    from .backup import _vendor
    from .common import connect_fido, device_has_pin, resolve_pin

    if args.pq_cmd == "install":
        leaf = load_leaf(args.cert)
    elif args.pq_cmd == "request":
        challenge = _read(args.challenge)
        if len(challenge) != 32:
            die("the issuer challenge must be exactly 32 bytes")
        if args.out.exists():
            die("request output already exists")
    dev, cid = connect_fido(exclusive=True)
    try:
        status, reply = _vendor(dev, cid, {1: STATUS})
        if status:
            die(f"PQ attestation unavailable (CTAP {status:#04x}), check the pqc-attestation build")
        if not isinstance(reply, dict) or type(reply.get(1)) is not bool:
            die("malformed PQ attestation status")
        if args.pq_cmd == "status":
            print("PQ certificate installed" if reply[1] else "No PQ certificate installed")
            return
        pin = resolve_pin(args, has_pin=device_has_pin(dev, cid), required=True)
        if args.pq_cmd == "request":
            data = request(dev, cid, pin, challenge)
            try:
                with args.out.open("xb") as output:
                    output.write(ctaphid.enc(data))
            except OSError as error:
                die(f"pending key generated, could not write request ({error.strerror}), repeat request")
            print("Pending public key and proof saved.")
        elif args.pq_cmd == "install":
            install(dev, cid, pin, leaf)
            print("PQ certificate installed. Enterprise attestation policy is unchanged.")
        elif args.pq_cmd == "clear":
            _command(dev, cid, pin, CLEAR, None, "clear both PQ slots")
            print("PQ identities removed. Check the remaining classical EA policy.")
    finally:
        dev.close()
