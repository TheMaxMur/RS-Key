#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Cross-verify on-device ML-DSA-44 and ML-DSA-65 signatures under THREE
independent implementations: dilithium-py (pure Python), OpenSSL (via pyca
`cryptography` >= 44), and — implicitly — the device's own `cfbk-mldsa`. Proves
the real device output interoperates with the wider ecosystem, not just our
host tests. Asks for a replug before its clean-slate reset — CTAP 2.1 §6.6
accepts a reset only just after power-up (see replug.py).

    nix develop -c python tests/64_pqc_crossverify.py

Needs `hidapi` + `dilithium-py` + `cryptography` >= 44 (OpenSSL >= 3.5 backend
for ML-DSA); all three are in the nix devshell python. Use the no-touch build.

Both verifiers check the packed self-attestation and assertion signatures
and reject a one-bit change to each signature.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import replug  # noqa: E402
from pqc_algorithms import self_signature  # noqa: E402
from ctaphid import decode, enc, find, read, send_cbor, write  # noqa: E402

try:
    from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65
except ImportError:
    sys.exit("missing dependency: pip install dilithium-py")

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:
    sys.exit("missing dependency: pip install 'cryptography>=44'")

import hid  # noqa: E402

CTAPHID_INIT = 0x86
CDH = bytes(range(32))

# (label, cose alg, dilithium-py class, pyca public-key class, pk_len, sig_len)
SETS = [
    ("ML-DSA-44", -48, ML_DSA_44, mldsa.MLDSA44PublicKey, 1312, 2420),
    ("ML-DSA-65", -49, ML_DSA_65, mldsa.MLDSA65PublicKey, 1952, 3309),
]


def ctap(dev, cid, cmd, fields=None):
    payload = bytes([cmd]) + (enc(fields) if fields is not None else b"")
    r = send_cbor(dev, cid, payload)
    return r[0], (decode(r[1:]) if len(r) > 1 else None)


def parse_mc(resp):
    ad = resp[2]
    clen = int.from_bytes(ad[53:55], "big")
    cose = decode(ad[55 + clen:])
    return ad[55:55 + clen], cose[3], cose.get(-1), ad, resp[1], resp[3]


def openssl_verify(cls, pk, msg, sig):
    try:
        cls.from_public_bytes(pk).verify(sig, msg)
        return True
    except InvalidSignature:
        return False


def main():
    info = find()
    if not info:
        sys.exit("No FIDO HID device found — is the board plugged in?")
    dev = hid.device()
    dev.open_path(info["path"])
    try:
        write(dev, b"\xff\xff\xff\xff" + bytes([CTAPHID_INIT, 0, 8]) + bytes(range(8)))
        cid = read(dev)[15:19]
        dev, cid = replug.reset(dev, "the clean-slate reset")

        for label, alg, dil, pyca_cls, pk_len, sig_len in SETS:
            req = {
                1: CDH,
                2: {"id": f"xverify.{alg}.example"},
                3: {"id": b"\x01\x02", "name": "xv"},
                4: [{"alg": alg, "type": "public-key"}],
            }
            status, resp = ctap(dev, cid, 0x01, req)
            assert status == 0x00, f"{label} makeCredential {status:#x}"
            cred_id, got_alg, pk, ad, fmt, att = parse_mc(resp)
            assert got_alg == alg and len(pk) == pk_len
            att_sig = self_signature(fmt, att, alg)

            # getAssertion under the same credential.
            status, ga = ctap(dev, cid, 0x02, {1: req[2]["id"], 2: CDH,
                                               3: [{"id": cred_id, "type": "public-key"}]})
            assert status == 0x00, f"{label} getAssertion {status:#x}"
            ga_ad, ga_sig = ga[2], ga[3]

            checks = [("attestation", ad + CDH, att_sig), ("assertion", ga_ad + CDH, ga_sig)]
            for what, msg, sig in checks:
                assert len(sig) == sig_len, f"{label} {what}: signature length {len(sig)}"
                dpy = dil.verify(pk, msg, sig)
                ossl = openssl_verify(pyca_cls, pk, msg, sig)
                mark = "OK" if (dpy and ossl) else "FAIL"
                print(f"{label} {what:11} dilithium-py={dpy} openssl={ossl}  [{mark}]")
                assert dpy, f"{label} {what}: dilithium-py rejected a valid device signature"
                assert ossl, f"{label} {what}: OpenSSL rejected a valid device signature"

                bad = bytes([sig[0] ^ 1]) + sig[1:]
                assert not dil.verify(pk, msg, bad), f"{label} {what}: dilithium-py accepted tamper"
                assert not openssl_verify(pyca_cls, pk, msg, bad), f"{label} {what}: OpenSSL accepted tamper"

        print("PASS (device ML-DSA-44 + -65 signatures verify under dilithium-py AND OpenSSL; tamper rejected)")
    finally:
        dev.close()


if __name__ == "__main__":
    main()
