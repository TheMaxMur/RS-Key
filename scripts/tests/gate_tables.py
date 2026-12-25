# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""Scripts with mandatory host mutation tests and their runners."""

from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
GATES = sorted(p.name for p in (HERE / "checks").glob("*_gate.py") if not p.name.startswith("test_"))
NAMED = {
    "build.sh": ("test_trustzone_build.py", "check.sh"),
    "../formal/run-tlc.sh": ("test_run_tlc.py", "../.github/workflows/deep-checks.yml"),
    "../formal/gen-configs.sh": ("test_config_gen_gate.py", "checks/config_gen_gate.py"),
    "checks/impact.py": ("test_impact.py", "hooks/pre-commit"),
    "testing/kani.sh": ("test_kani_sh.py", "../.github/workflows/ci.yml"),
    "checks/comutate.py": ("test_comutate.py", "check-assurance.sh"),
    "checks/crate_graph.py": ("test_crate_graph.py", "check.sh"),
    "generators/generate_ui_themes.py": ("test_generate_ui_themes.py", "check.sh"),
    "generators/generate_ui_fonts.py": ("test_generate_ui_fonts.py", "check.sh"),
    "fuzz/external_corpus.py": ("test_external_corpus.py", "check.sh"),
    "formal/security_trace.py": ("test_security_trace.py", "check-assurance.sh"),
    "formal/trace_map.py": ("test_trace_map.py", "check-assurance.sh"),
    "checks/docs_constants.py": ("test_docs_constants.py", "check.sh"),
    "checks/gate_union.py": ("test_gate_union.py", "check.sh"),
    "metrics/complexity_gate.sh": ("test_complexity_gate.py", "check.sh"),
    "formal/token_refinement.sh": ("test_token_refinement.py", "check-assurance.sh"),
    "reproduce.sh": ("test_reproduce.py", "check.sh"),
    "mutants/mutants-all.sh": ("test_mutants_all.py", "mutants/mutants-container.sh"),
    "mutants/mutants-container.sh": ("test_mutants_all.py", "../.github/workflows/deep-checks.yml"),
    "mutants/mutants-nextest.sh": ("test_mutants_all.py", "mutants/mutants-all.sh"),
}
BOARD_TABLES = {
    "../tests/54_sram_residue.py": "test_sram_residue_dump.py",
    "../tests/29_reset_power_cut.py": "test_reset_power_cut.py",
}


def tables():
    """(subject, its mutation table) for every half of the roster."""
    return ([(g, f"test_{g}") for g in GATES]
            + [(g, t) for g, (t, _) in NAMED.items()]
            + sorted(BOARD_TABLES.items()))
