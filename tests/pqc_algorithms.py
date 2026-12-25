# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Expected getInfo orders and packed self-attestation for ML-DSA credentials."""

CLASSIC = [-7, -35, -36, -8]
STANDALONE = [-50, -49, -48]
PQC = STANDALONE + CLASSIC
COMPOSITE = [-57, -56, -55, -54, -58]
GET_INFO_ORDERS = (CLASSIC, PQC, COMPOSITE + CLASSIC, COMPOSITE + PQC)


def self_signature(fmt, statement, alg):
    """Return the packed signature only if it names the credential algorithm."""
    assert fmt == "packed", f"fmt={fmt!r}"
    assert set(statement) == {"alg", "sig"}, f"self attestation fields: {set(statement)}"
    assert statement["alg"] == alg, f"attestation alg {statement['alg']}, expected {alg}"
    return statement["sig"]
