# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""Optional algorithms must not hide an unrelated getInfo mismatch."""

import json
from pathlib import Path
import runpy
import sys

import pytest


@pytest.fixture
def metadata(monkeypatch):
    monkeypatch.setattr(sys, "path", sys.path.copy())
    return runpy.run_path(str(Path(__file__).resolve().parents[2] / "tests/62_metadata_statement.py"))


@pytest.mark.parametrize("conformance", [False, True])
@pytest.mark.parametrize("prefix", [[], [-50, -49, -48], [-57, -56, -55, -54, -58],
                                    [-57, -56, -55, -54, -58, -50, -49, -48]])
def test_pqc_profiles_preserve_the_base_statement(metadata, conformance, prefix):
    statement = json.loads(Path(metadata["META"]).read_text())
    path = metadata["CONF_META" if conformance else "META"]
    live = json.loads(Path(path).read_text())["authenticatorGetInfo"]
    live["algorithms"][:0] = [{"alg": alg, "type": "public-key"} for alg in prefix]
    sent = {name for _, name in metadata["ENCRYPTED_MEMBERS"]}
    compare = metadata["compare_get_info"]
    compare(statement, live, sent)
    live["maxMsgSize"] += 1
    with pytest.raises(SystemExit, match="drifted"):
        compare(statement, live, sent)


@pytest.mark.parametrize("prefix", [[-54], [-50, -48], [-48, -49, -50], [-51]])
def test_get_info_refuses_partial_reordered_or_unknown_groups(metadata, prefix):
    statement = json.loads(Path(metadata["META"]).read_text())
    live = statement["authenticatorGetInfo"].copy()
    live["algorithms"] = [{"alg": alg, "type": "public-key"} for alg in prefix] + live["algorithms"]
    sent = {name for _, name in metadata["ENCRYPTED_MEMBERS"]}
    with pytest.raises(SystemExit, match="drifted"):
        metadata["compare_get_info"](statement, live, sent)
