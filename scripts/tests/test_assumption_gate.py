# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

import pathlib
import shutil
import subprocess
import sys

import pytest

import assumption_gate
import gate_lines

pytestmark = pytest.mark.assurance

HERE = pathlib.Path(__file__).resolve().parents[1]

MODULE = """------------------------- MODULE Probe -------------------------
EXTENDS Naturals

CONSTANTS
    PowerOnClearsScratch2,
    BugSomething

VARIABLES recorded

TypeOK == recorded \\in {"clear", "batch"}

ColdReset ==
    /\\ recorded' = IF PowerOnClearsScratch2 THEN "clear" ELSE recorded

Next == ColdReset

Spec == [][Next]_recorded
=============================================================================
"""

CFG = """SPECIFICATION Spec
CONSTANTS
    PowerOnClearsScratch2 = {clears}
    BugSomething = FALSE
INVARIANTS
    TypeOK
"""

ENTRY = """[[assumption]]
constant = "PowerOnClearsScratch2"
statement = "s"
discharged_by = "d"
risk = "usability"
"""


@pytest.fixture
def tree(tmp_path, monkeypatch):
    """A minimal formal/ + registry the gate is pointed at."""
    formal = tmp_path / "formal"
    formal.mkdir()
    (formal / "Probe.tla").write_text(MODULE, encoding="utf-8")
    (formal / "Probe.cfg").write_text(CFG.format(clears="TRUE"), encoding="utf-8")
    (formal / "ProbeCarry.cfg").write_text(CFG.format(clears="FALSE"), encoding="utf-8")
    registry = tmp_path / "assumptions.toml"
    registry.write_text(ENTRY, encoding="utf-8")
    monkeypatch.setattr(assumption_gate, "FORMAL", formal)
    monkeypatch.setattr(assumption_gate, "REGISTRY", registry)
    return formal, registry


def problems(_tree=None):
    return assumption_gate.audit()[0]


def test_a_two_armed_assumption_an_action_reads_is_clean(tree):
    assert problems() == []


def test_the_shipped_registry_matches_the_shipped_model():
    # No fixture: this one runs against the real tree, which is the row CI runs.
    assert assumption_gate.audit()[0] == []


def test_every_boot_mutant_runs_on_the_arm_that_carries_too():
    """The rows exist to say the mutants still fall there, so pin the arm.

    `run-tlc.sh` lists the family with `ls`, and `floors.txt` records only a
    verdict — flipping all three back to the TRUE arm by hand leaves both silent,
    and `BootCarry.cfg` alone would keep the two-armed rule satisfied.
    """
    arms = assumption_gate.assignments()["PowerOnClearsScratch2"]
    carries = {cfg for cfg, value in arms.items() if value == "FALSE"}
    mutants = {p.name for p in assumption_gate.config_dir(assumption_gate.FORMAL).glob("BootCarryMut_*.cfg")}
    assert mutants, "the carry-arm mutants have gone"
    assert carries == {"BootCarry.cfg"} | mutants
    assert len(mutants) == len({p.name for p in assumption_gate.config_dir(assumption_gate.FORMAL).glob("BootMut_*.cfg")})


def test_an_assumption_every_configuration_pins_the_same_way_is_an_axiom(tree):
    formal, _ = tree
    (formal / "ProbeCarry.cfg").unlink()
    assert any("is an axiom" in p for p in problems())


def test_an_assumption_no_action_reads_is_a_comment_with_a_type(tree):
    # The pre-D4 shape exactly: declared, ASSUMEd, and branched on nowhere.
    formal, _ = tree
    (formal / "Probe.tla").write_text(
        MODULE.replace(
            '/\\ recorded\' = IF PowerOnClearsScratch2 THEN "clear" ELSE recorded',
            '/\\ recorded\' = "clear"',
        ).replace("Next == ColdReset", "ASSUME PowerOnClearsScratch2\n\nNext == ColdReset"),
        encoding="utf-8")
    assert any("reaches a definition that reads it" in p for p in problems())


def test_an_assumption_whose_two_branches_are_the_same_text_is_caught(tree):
    """`read_by_an_action` answers "is it read", which an inert arm satisfies.
    This answers "does reading it change anything" — the defect `fc7491a` shipped
    and had to delete by hand, one registry out."""
    formal, _ = tree
    (formal / "Probe.tla").write_text(
        MODULE.replace(
            'IF PowerOnClearsScratch2 THEN "clear" ELSE recorded',
            'IF PowerOnClearsScratch2 THEN recorded ELSE recorded',
        ),
        encoding="utf-8")
    assert any("the same text" in p for p in problems()), problems()


def test_the_swapped_arms_are_NOT_caught_and_that_is_recorded(tree):
    """The limit, driven rather than asserted. Swap the branches and the text
    differs, so every rule here is satisfied while the constant means the
    opposite of what the registry says — nothing but a reader of the wall clock
    catches it, and the docstring says so."""
    formal, _ = tree
    (formal / "Probe.tla").write_text(
        MODULE.replace(
            'IF PowerOnClearsScratch2 THEN "clear" ELSE recorded',
            'IF PowerOnClearsScratch2 THEN recorded ELSE "clear"',
        ),
        encoding="utf-8")
    assert problems() == [], problems()


def test_a_constant_only_a_block_comment_names_is_still_a_comment(tree):
    """`(* … *)` prose sits below the first definition in every real module."""
    formal, _ = tree
    (formal / "Probe.tla").write_text(
        MODULE.replace(
            '/\\ recorded\' = IF PowerOnClearsScratch2 THEN "clear" ELSE recorded',
            '/\\ recorded\' = "clear"',
        ).replace("Next == ColdReset",
                  "(* PowerOnClearsScratch2 is what a cold reset does. *)\n\nNext == ColdReset"),
        encoding="utf-8")
    assert any("reaches a definition that reads it" in p for p in problems())


def test_a_constant_named_below_the_module_terminator_is_not_read(tree):
    formal, _ = tree
    (formal / "Probe.tla").write_text(
        MODULE.replace(
            '/\\ recorded\' = IF PowerOnClearsScratch2 THEN "clear" ELSE recorded',
            '/\\ recorded\' = "clear"',
        ) + "\nPowerOnClearsScratch2\n",
        encoding="utf-8")
    assert any("reaches a definition that reads it" in p for p in problems())


def test_a_constant_reached_only_through_a_symmetry_root_is_read(tree):
    """`SYMMETRY`, `CONSTRAINT`, `VIEW` and `ALIAS` name definitions TLC runs."""
    formal, _ = tree
    (formal / "Probe.tla").write_text(
        MODULE.replace(
            '/\\ recorded\' = IF PowerOnClearsScratch2 THEN "clear" ELSE recorded',
            '/\\ recorded\' = "clear"',
        ).replace("Next == ColdReset", "Symm == PowerOnClearsScratch2\n\nNext == ColdReset"),
        encoding="utf-8")
    for name in ("Probe.cfg", "ProbeCarry.cfg"):
        cfg = formal / name
        cfg.write_text(cfg.read_text(encoding="utf-8") + "SYMMETRY Symm\n", encoding="utf-8")
    assert problems() == []


def test_a_constant_only_an_orphan_definition_reads_is_still_a_comment(tree):
    """The rule's own failure family, one level in.

    `Orphan == PowerOnClearsScratch2` with nothing mentioning `Orphan` is as
    inert as the `ASSUME` above, and the rule read it as satisfied for as long
    as it only asked whether the module mentions the name anywhere.
    """
    formal, _ = tree
    (formal / "Probe.tla").write_text(
        MODULE.replace(
            '/\\ recorded\' = IF PowerOnClearsScratch2 THEN "clear" ELSE recorded',
            '/\\ recorded\' = "clear"',
        ).replace("Next == ColdReset", "Orphan == PowerOnClearsScratch2\n\nNext == ColdReset"),
        encoding="utf-8")
    assert any("reaches a definition that reads it" in p for p in problems())


def test_a_constant_a_root_reaches_through_a_helper_is_clean(tree):
    """And the other direction: two hops from a checked name is still read."""
    formal, _ = tree
    (formal / "Probe.tla").write_text(
        MODULE.replace(
            '/\\ recorded\' = IF PowerOnClearsScratch2 THEN "clear" ELSE recorded',
            "/\\ recorded' = Cleared",
        ).replace("Next == ColdReset",
                  'Cleared == IF PowerOnClearsScratch2 THEN "clear" ELSE recorded\n\nNext == ColdReset'),
        encoding="utf-8")
    assert problems() == []


def test_an_assumption_with_no_registry_entry_is_refused(tree):
    _, registry = tree
    registry.write_text("", encoding="utf-8")
    assert any("not in the registry" in p for p in problems())


def test_a_registry_entry_no_configuration_assigns_is_refused(tree):
    _, registry = tree
    registry.write_text(ENTRY.replace("PowerOnClearsScratch2", "NeverAssigned"), encoding="utf-8")
    assert any("no configuration assigns it" in p for p in problems())


@pytest.mark.parametrize("field", sorted(assumption_gate.HAND_FIELDS - {"constant"}))
def test_every_hand_written_field_is_required(tree, field):
    _, registry = tree
    registry.write_text(
        "\n".join(l for l in ENTRY.splitlines() if not l.startswith(field)), encoding="utf-8")
    assert any("missing" in p for p in problems())


def test_a_risk_outside_the_vocabulary_is_refused(tree):
    _, registry = tree
    registry.write_text(ENTRY.replace('risk = "usability"', 'risk = "medium"'), encoding="utf-8")
    assert any("is not one of" in p for p in problems())


def test_a_field_the_header_does_not_name_is_refused(tree):
    """The header says HAND-WRITTEN FIELDS ONLY and nothing held it: a derived
    column typed by hand beside the four was free, and read like evidence."""
    _, registry = tree
    registry.write_text(ENTRY + 'arms = "TRUE and FALSE"\n', encoding="utf-8")
    assert any("`arms` is not a hand-written field" in p for p in problems()), problems()


def test_a_misspelled_field_is_named_as_well_as_missed(tree):
    """`missing` said which field was absent and not what stood in its place."""
    _, registry = tree
    registry.write_text(ENTRY.replace("discharged_by", "dischargd_by"), encoding="utf-8")
    found = problems()
    assert any("missing ['discharged_by']" in p for p in found), found
    assert any("`dischargd_by` is not a hand-written field" in p for p in found), found


def test_a_top_level_key_is_refused(tree):
    """A `[derived]` table beside the entries is the same column, one door over."""
    _, registry = tree
    registry.write_text("[derived]\narms = 2\n\n" + ENTRY, encoding="utf-8")
    assert any("top-level `derived`" in p for p in problems()), problems()


def test_an_entry_with_no_constant_is_refused_not_dropped(tree):
    """A misspelled `constant` was a KeyError out of the dict comprehension, and
    keying entries by `.get` alone would drop the entry without a word."""
    _, registry = tree
    registry.write_text(ENTRY + "\n" + ENTRY.replace("constant", "constnat"), encoding="utf-8")
    found = problems()
    assert any("names no `constant`" in p for p in found), found
    assert any("`constnat` is not a hand-written field" in p for p in found), found


# --- the row that runs it -----------------------------------------------------


def test_check_assurance_sh_runs_this_gate():
    """Read through `gate_lines.runs`, so a `#` in front of the row is not a run."""
    text = (HERE / "check-assurance.sh").read_text(encoding="utf-8")
    assert gate_lines.runs(text, "python scripts/checks/assumption_gate.py")


def row(root):
    """The row's own command, `python scripts/checks/assumption_gate.py`, over `root`."""
    return subprocess.run([sys.executable, "scripts/checks/assumption_gate.py"],
                          cwd=root, capture_output=True, text=True)


def test_the_row_goes_red_on_a_planted_field_and_green_without_it(tmp_path):
    """Through the process, not `audit()`: the row reads an exit code, and a
    finding `main` did not turn into one leaves the row green."""
    root = tmp_path / "tree"
    for sub in ("scripts/checks", "formal", "assurance"):
        (root / sub).mkdir(parents=True)
    for name in ("assumption_gate.py", "config_gen_gate.py", "tlc_inputs.py"):
        shutil.copy(HERE / "checks" / name, root / "scripts/checks")
    (root / "formal" / "Probe.tla").write_text(MODULE, encoding="utf-8")
    (root / "formal" / "Probe.cfg").write_text(CFG.format(clears="TRUE"), encoding="utf-8")
    (root / "formal" / "ProbeCarry.cfg").write_text(CFG.format(clears="FALSE"), encoding="utf-8")
    registry = root / "assurance" / "assumptions.toml"
    registry.write_text(ENTRY, encoding="utf-8")
    clean = row(root)
    assert clean.returncode == 0, clean.stderr
    registry.write_text(ENTRY + 'arms = "TRUE and FALSE"\n', encoding="utf-8")
    red = row(root)
    assert red.returncode == 1, red.stdout
    assert "`arms` is not a hand-written field" in red.stderr


def test_a_defect_switch_is_not_mistaken_for_an_assumption(tree):
    # `BugSomething` is Boolean and pinned FALSE everywhere, which is exactly the
    # shape rule three refuses — for an assumption. A switch is meant to be pinned.
    assert not any("BugSomething" in p for p in problems())
