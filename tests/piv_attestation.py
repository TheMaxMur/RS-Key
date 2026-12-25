# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Run ykman provisioning against a disposable store. No PC/SC or HID devices.

nix develop -c python tests/piv_attestation.py tools/emu/target/<host>/release/cfbk-emu
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from click.testing import CliRunner
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

import emu
import third_party

AUTH = ("-m", "0102030405060708" * 3)
PEM = serialization.Encoding.PEM


@contextmanager
def emulator(binary, store):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    os.environ[emu.ENV_CCID_ADDR] = f"127.0.0.1:{port}"
    args = [binary, "raw", "--store", store, "--yubico", "--fido-port", "0", "--ccid-port", str(port)]
    with subprocess.Popen(args) as process:
        try:
            for _ in range(300):
                assert process.poll() is None, "emulator exited before serving CCID"
                try:
                    with socket.create_connection(("127.0.0.1", port)):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise TimeoutError("emulator CCID socket")
            yield
        finally:
            process.terminate()


def ca(name, public, parent, signing_key, ski):
    subject = x509.Name([x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "Example PKI"),
                         x509.NameAttribute(x509.NameOID.ORGANIZATIONAL_UNIT_NAME, "Device enrollment"),
                         x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(parent or subject)
            .public_key(public).serial_number(x509.random_serial_number())
            .not_valid_before(datetime(2025, 2, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2037, 3, 5, tzinfo=timezone.utc))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0 if parent else 1), True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
            .add_extension(x509.SubjectKeyIdentifier(ski), False)
            .sign(signing_key, hashes.SHA384()))


def check_chain(cli, path, root, issuer, public):
    exported = x509.load_pem_x509_certificate(cli("certificates", "export", "f9", "-"))
    assert exported == issuer
    leaf = x509.load_pem_x509_certificate(cli("keys", "attest", "9a", "-"))
    assert leaf.public_key() == public
    assert leaf.issuer.public_bytes() == issuer.subject.public_bytes()
    assert leaf.not_valid_before_utc == issuer.not_valid_before_utc
    assert leaf.not_valid_after_utc == issuer.not_valid_after_utc
    assert leaf.signature_hash_algorithm.name == "sha256"
    assert 0 < leaf.serial_number.bit_length() <= 128
    assert not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert x509.ExtensionOID.KEY_USAGE not in [e.oid for e in leaf.extensions]
    aki = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
    assert aki == issuer.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    ext = {e.oid.dotted_string: e.value.value for e in leaf.extensions if isinstance(e.value, x509.UnrecognizedExtension)}
    arc = "1.3.6.1.4.1.41482.3."
    assert len(ext[arc + "3"]) == 3 and ext[arc + "8"] == bytes([2, 1]) and len(ext[arc + "9"]) == 1
    assert ext[arc + "7"][0] == 2 and int.from_bytes(ext[arc + "7"][2:], "big") == cli.serial
    leaf.verify_directly_issued_by(issuer)
    issuer.verify_directly_issued_by(root)
    for name, cert in (("root", root), ("issuer", issuer), ("leaf", leaf)):
        (path / name).write_bytes(cert.public_bytes(PEM))
    subprocess.run(["openssl", "verify", "-CAfile", "root", "-untrusted", "issuer", "leaf"],
                   cwd=path, check=True)
    return leaf.serial_number


def run(binary, path):
    emu.install()
    store = path / "card.store"
    with emulator(binary, store):
        device = third_party._install_ykman()
        assert device
        from ykman._cli.__main__ import cli

        def piv(*args, data=None):
            result = CliRunner().invoke(cli, [*device, "piv", *args], input=data, obj={})
            if result.exception:
                raise AssertionError((args, result.output)) from result.exception
            return result.stdout_bytes

        piv.serial = int(device[1])
        root_key = ec.generate_private_key(ec.SECP384R1())
        root = ca("Enterprise root", root_key.public_key(), None, root_key, b"example-root")
        public = serialization.load_pem_public_key(piv("keys", "generate", "9a", "-a", "ECCP384", *AUTH, "-"))
        original = x509.load_pem_x509_certificate(piv("certificates", "export", "f9", "-"))
        x509.load_pem_x509_certificate(piv("keys", "attest", "9a", "-")).verify_directly_issued_by(original)
        for algorithm in (ec.SECP256R1(), ec.SECP384R1(), 2048, 3072, 4096):
            key = (rsa.generate_private_key(65537, algorithm) if isinstance(algorithm, int)
                   else ec.generate_private_key(algorithm))
            issuer = ca(f"F9 {key.key_size}", key.public_key(), root.subject, root_key, os.urandom(16))
            private = key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            piv("keys", "import", "f9", *AUTH, "-", data=private)
            assert serialization.load_pem_public_key(piv("keys", "export", "f9", "-")) == key.public_key()
            # Between writes the previous certificate cannot verify the new signature.
            previous = x509.load_pem_x509_certificate(piv("certificates", "export", "f9", "-"))
            mismatch = x509.load_pem_x509_certificate(piv("keys", "attest", "9a", "-"))
            assert mismatch.issuer == previous.subject
            try:
                mismatch.verify_directly_issued_by(previous)
            except (InvalidSignature, ValueError, TypeError):
                pass
            else:
                raise AssertionError("mismatch verified")
            piv("certificates", "import", "f9", *AUTH, "-", data=issuer.public_bytes(PEM))
            assert check_chain(piv, path, root, issuer, public) != mismatch.serial_number
            print(f"verified F9 import and chain for {key.key_size}", flush=True)

    with emulator(binary, store):
        check_chain(piv, path, root, issuer, public)
        piv("reset", "-f")
        public = serialization.load_pem_public_key(piv("keys", "generate", "9a", *AUTH, "-"))
        check_chain(piv, path, root, issuer, public)
        for algorithm in ("ECCP256", "ECCP384", "RSA2048", "RSA3072", "RSA4096"):
            generated = serialization.load_pem_public_key(piv("keys", "generate", "f9", "-a", algorithm, *AUTH, "-"))
            issuer = ca("Generated F9", generated, root.subject, root_key, os.urandom(20))
            piv("certificates", "import", "f9", *AUTH, "-", data=issuer.public_bytes(PEM))
            check_chain(piv, path, root, issuer, public)
            print(f"verified generated F9 {algorithm}", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        run(Path(sys.argv[1]).resolve(), Path(work))
