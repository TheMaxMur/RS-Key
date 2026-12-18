# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Expected getInfo order for each combination of the two PQC features."""

CLASSIC = [-7, -35, -36, -8]
STANDALONE = [-50, -49, -48]
PQC = STANDALONE + CLASSIC
COMPOSITE = [-57, -56, -55, -54, -58]
GET_INFO_ORDERS = (CLASSIC, PQC, COMPOSITE + CLASSIC, COMPOSITE + PQC)
