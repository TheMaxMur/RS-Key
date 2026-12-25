#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""Test method coverage and rendering on copies of the real evidence bundles."""

import pathlib
import re
import shutil
import subprocess

import pytest

import bounds_gate
import gate_lines

pytestmark = pytest.mark.assurance

ROOT = pathlib.Path(__file__).resolve().parents[2]


class Tree:
    """The real bundles, their ledger and the two pages used for navigation."""

    def __init__(self, root):
        self.root = root
        (root / "assurance/bundle").mkdir(parents=True)
        (root / "docs").mkdir(parents=True)
        shutil.copy(ROOT / "assurance/configurations.toml", root / "assurance")
        for src in sorted((ROOT / "assurance/bundle").glob("*.toml")):
            shutil.copy(src, root / "assurance/bundle" / src.name)
        for rel in ("docs/authorization-slice.md", "docs/assurance-bounds.md"):
            shutil.copy(ROOT / rel, root / rel)

    def edit(self, rel, old, new, count=1):
        """Replace `old` exactly `count` times, failing loudly if the tree moved."""
        path = self.root / rel
        text = path.read_text()
        assert text.count(old) == count, (
            f"{rel} says {old!r} {text.count(old)} times, not {count}"
        )
        path.write_text(text.replace(old, new))

    def set_bound(self, rel, ordinal, key, value):
        """Rewrite one `bound_*` line of one `[[method]]` row.

        Anchored by ORDINAL rather than by neighbouring text: `bound_channels =
        2` is four rows of this bundle with four different consequences, which is
        the reason the consequence is per-row in the first place, and the line
        after it is no longer the next bound.
        """
        path = self.root / rel
        out, index, in_method, hits = [], 0, False, 0
        for line in path.read_text().splitlines(keepends=True):
            if line.startswith("["):
                in_method = line.startswith("[[method]]")
                index += in_method
            if index == ordinal and in_method and line.startswith(f"{key} = "):
                line, hits = f"{key} = {value}\n", hits + 1
            out.append(line)
        assert hits == 1, f"{rel} method #{ordinal}: {key} begins {hits} lines, not 1"
        path.write_text("".join(out))

    def strip_bounds(self, rel, ordinal):
        """Every `bound_*` and `stops_*` line of one `[[method]]` row, removed.

        Written as a walk rather than as a literal because the two now alternate:
        pasting the four lines of a row would paste two consequences with them.
        """
        path = self.root / rel
        out, index, in_method = [], 0, False
        for line in path.read_text().splitlines(keepends=True):
            if line.startswith("["):
                in_method = line.startswith("[[method]]")
                index += in_method
            if index == ordinal and in_method and line.startswith(("bound_", "stops_")):
                continue
            out.append(line)
        path.write_text("".join(out))

    def page(self):
        findings, page = bounds_gate.audit(self.root, publish=True)
        assert not findings, findings
        return page

    def problems(self):
        return bounds_gate.audit(self.root)[0]

    def records(self):
        return bounds_gate.table(bounds_gate.bundles(self.root, []))


@pytest.fixture
def tree(tmp_path):
    return Tree(tmp_path)


def drop_line(tree, rel, prefix):
    """Delete the one line beginning `prefix`, failing loudly if it is not one."""
    path = tree.root / rel
    lines = path.read_text().splitlines(keepends=True)
    hits = [line for line in lines if line.startswith(prefix)]
    assert len(hits) == 1, f"{rel}: {prefix!r} begins {len(hits)} lines, not 1"
    path.write_text("".join(line for line in lines if line is not hits[0]))


def set_line(tree, rel, prefix, replacement):
    """Rewrite the one line beginning `prefix`. Same assertion, same reason."""
    path = tree.root / rel
    lines = path.read_text().splitlines(keepends=True)
    hits = [i for i, line in enumerate(lines) if line.startswith(prefix)]
    assert len(hits) == 1, f"{rel}: {prefix!r} begins {len(hits)} lines, not 1"
    lines[hits[0]] = replacement + "\n"
    path.write_text("".join(lines))


def only(problems, needle):
    """The problems mentioning `needle`, so a message is asserted, not a count.

    On a failure this prints `assert []` and the UNFILTERED list is on the
    `+ where …` line under it. Read that line: a neutered rule reported as "the
    gate stayed silent" is usually a NEIGHBOUR's rule having fired instead.
    """
    return [p for p in problems if needle in p]


# --- both directions of green -------------------------------------------------


def test_the_fixture_is_green(tree):
    assert tree.problems() == []


def test_this_checkout_is_green():
    findings, summary = bounds_gate.audit(ROOT)
    assert findings == [], findings
    assert summary.startswith("bounds-gate: ok")


def test_a_change_with_no_consequence_stays_green(tree):
    """The control. A comment in a bundle and a non-bound key in a method row
    move no bound, so the page is unchanged and every rule stays quiet."""
    path = tree.root / "assurance/bundle/SEC-FIDO-001.toml"
    path.write_text(path.read_text() + '\n# a note that bounds nothing\n')
    tree.edit(
        "assurance/bundle/SEC-FIDO-003.toml",
        "bound_sequence = 5",
        'note_for_the_reader = "not a bound"\nbound_sequence = 5',
    )
    assert tree.problems() == []


def test_the_table_tracks_each_method_bound(tree):
    tree.edit("assurance/bundle/SEC-FIDO-001.toml", "bound_sequence = 5", "bound_sequence = 9999")
    tree.set_bound("assurance/bundle/SEC-FIDO-001.toml", 5, "bound_channels", 77)
    page = tree.page()
    assert "| `bound_sequence` | `9999` |" in page
    assert "| `bound_channels` | `77` |" in page


@pytest.mark.parametrize("damage", ["deleted", "extra"])
def test_a_renderer_that_loses_or_adds_a_row_is_refused(tree, monkeypatch, damage):
    original = bounds_gate.render

    def broken(root, records):
        return original(root, records[:-1] if damage == "deleted" else records + [records[-1]])

    monkeypatch.setattr(bounds_gate, "render", broken)
    assert only(tree.problems(), "bound row(s) against")


def test_the_slice_section_stops_naming_the_page(tree):
    """A section that lost its table owes the reader where the table went."""
    tree.edit("docs/authorization-slice.md", "(assurance-bounds.md)", "(scopes.txt)")
    assert only(tree.problems(), "does not name assurance-bounds.md")


def test_the_slice_section_deleted_outright(tree):
    tree.edit("docs/authorization-slice.md", "## The bounds", "## The former bounds")
    assert only(tree.problems(), "has no `## The bounds` section")


def test_a_consequence_attached_to_no_bound(tree):
    """`stops_*` with no `bound_*` twin: prose in a field the table reads as evidence."""
    tree.edit(
        "assurance/bundle/SEC-FIDO-001.toml",
        "bound_sequence = 5",
        'bound_sequence = 5\nstops_seqence = "a typo is a consequence attached to nothing"',
    )
    assert only(tree.problems(), "`stops_seqence` names no `bound_seqence`")


def test_a_consequence_that_answers_nothing(tree):
    """The field occupied rather than filled — `bundle_gate.NON_ANSWERS`' spelling."""
    set_line(
        tree,
        "assurance/bundle/SEC-FIDO-001.toml",
        "stops_relation_tuples = ",
        'stops_relation_tuples = "n/a"',
    )
    assert only(tree.problems(), "which answers nothing")


def test_a_limit_is_required_for_every_bound(tree):
    drop_line(tree, "assurance/bundle/SEC-FIDO-007.toml", "stops_tagged_owners = ")
    assert only(tree.problems(), "`bound_tagged_owners` has no `stops_tagged_owners`")


def test_a_bundle_cannot_drop_the_entire_consequence_column(tree):
    path = tree.root / "assurance/bundle/SEC-FIDO-001.toml"
    path.write_text(re.sub(r"^stops_.*$", "", path.read_text(), flags=re.M))
    assert only(tree.problems(), "has no `stops_")


def test_a_method_must_keep_a_bound(tree):
    tree.strip_bounds("assurance/bundle/SEC-FIDO-001.toml", 1)
    assert only(tree.problems(), "method #1: no named bound")


def test_no_bundles_cannot_produce_a_report(tree):
    for path in (tree.root / "assurance/bundle").glob("*.toml"):
        path.unlink()
    assert only(tree.problems(), "no evidence bundles to render")


def test_a_bundle_with_no_property_id_names_nothing(tree):
    tree.edit("assurance/bundle/SEC-FIDO-005.toml", 'id = "SEC-FIDO-005"', 'name = "SEC-FIDO-005"')
    assert only(tree.problems(), "would be attributed to nothing")


def test_the_bare_prefix_is_not_a_bound(tree):
    """`bound_` IS the wildcard `bundle_gate.REQUIRED` spells, and a key that is
    the wildcard bounds nothing — the two files agree about that rather than
    each deciding."""
    tree.edit(
        "assurance/bundle/SEC-FIDO-001.toml",
        "bound_sequence = 5",
        "bound_ = 0\nbound_sequence = 5",
    )
    assert all(record["bound"] for record in tree.records())
    assert tree.problems() == []


def test_every_bound_of_every_bundle_reaches_the_page(tree):
    """Every bound has a row in the document handed to mdBook."""
    page = tree.page()
    printed = len(bounds_gate.BOUND_ROW.findall(page))
    assert printed == len(tree.records()) > 0
    for record in tree.records():
        assert f"`bound_{record['bound']}`" in page


def test_every_bundle_reaches_the_summary(tree):
    page = tree.page()
    for record in tree.records():
        assert f"| `{record['property']}` |" in page
        assert record["bundle"] in page


def test_a_row_note_travels_with_every_method_row(tree):
    """The fallback the `—` cells point at is rendered, or the page explains
    nothing at all while the column is empty."""
    page = tree.page()
    assert page.count("> **Row note (`shipped_relation`).**") == len({(r["bundle"], r["index"]) for r in tree.records()})


def test_a_value_that_is_prose_rather_than_a_number_still_renders(tree):
    """`bound_totals` is `full symbolic u16 — not a shrink`, which is a bound
    saying it is not one. A renderer that assumed an int would drop it."""
    page = tree.page()
    assert "| `bound_totals` | full symbolic u16 — not a shrink," in page


def test_a_pipe_in_a_bundle_string_cannot_break_the_table(tree):
    tree.edit(
        "assurance/bundle/SEC-FIDO-001.toml",
        "bound_totals = \"full symbolic u16 — not a shrink, and saying so is the point\"",
        "bound_totals = \"a | b\"",
    )
    assert tree.problems() == []
    assert "| `bound_totals` | a \\| b |" in tree.page()


# --- the page itself ----------------------------------------------------------


def test_a_missing_page_is_refused(tree):
    (tree.root / "docs/assurance-bounds.md").unlink()
    assert only(tree.problems(), "must contain exactly one")


def test_the_page_and_standalone_report_carry_the_disclaimer(tree, capsys):
    source = (tree.root / bounds_gate.ARTIFACT).read_text()
    page = source.replace(bounds_gate.MARKER, tree.page())
    assert page.count("cfb-Key is not formally verified") == 1
    assert bounds_gate.run(tree.root, publish=True) == 0
    assert "cfb-Key is not formally verified" in capsys.readouterr().out


def test_the_page_says_which_properties_it_renders_and_why(tree):
    """Requirement: the decision is on the page, not only in the commit."""
    page = tree.page()
    bundled = {r["property"] for r in tree.records()}
    assert f"These {len(bundled)} bundles" in page
    tranche = bounds_gate.launch_tranche(tree.root)
    assert f"{len(set(tranche) - bundled)} of {len(tranche)}" in page


def test_the_rows_without_a_bundle_are_derived_from_the_ledger(tree):
    """The list on the page is the ledger's tranche minus the bundles, so a row
    gaining a bundle removes it from the sentence without anyone retyping it.

    `<=` and not `<`. The strict form was true the day this was written and was
    never the claim: it quietly asserted that SOME `p0-launch` row still had no
    bundle, which stopped being a fact when the six `SEC-STORE-*` bundles landed
    and the difference went empty. The derivation is what this case is about, and
    it holds at equality — the page then names no unbundled row instead of naming
    a wrong one, which is the direction it should fail in.
    """
    tranche = bounds_gate.launch_tranche(tree.root)
    bundled = {r["property"] for r in tree.records()}
    assert set(bundled) <= set(tranche)
    page = tree.page()
    for pid in tranche:
        assert f"`{pid}`" in page, f"{pid} is in the tranche and on no line of the page"
    assert "`SEC-STORE-006`" in page


def test_a_tranche_row_that_lost_its_bundle_is_named_on_the_page(tree):
    """The same derivation, run over a tranche that is KNOWN to be uncovered.

    The case above holds at equality, and so does `unbundled = []` — the whole
    derivation hardcoded to "none are missing" passed all 46 cases of this table,
    because every `p0-launch` row carries a bundle today and the page's sentence
    reads `0 of its 17 rows` either way. Removing one bundle makes the difference
    exactly one row, which the page then has to NAME; the hardcoded empty answer
    still prints `0` and `none`, and that is this case going red.
    """
    orphan = "SEC-STORE-006"
    (tree.root / f"assurance/bundle/{orphan}.toml").unlink()
    tranche = bounds_gate.launch_tranche(tree.root)
    page = bounds_gate.render(tree.root)
    assert f"1 of {len(tranche)} `p0-launch` properties have no bundle" in page
    assert f"include `{orphan}`." in page


def test_a_tranche_that_resolves_to_nothing(tree):
    """A denominator of 0 reads as a complete tree; a source that is THERE and
    resolves to nothing is a reader that stopped, not a fact about the tree."""
    tree.edit("assurance/configurations.toml", 'p0-launch = [', "p0-launch-renamed = [")
    assert only(tree.problems(), "resolves no `p0-launch` row")


def test_report_preserves_the_source_page(tree, capsys):
    source = tree.root / bounds_gate.ARTIFACT
    before = source.read_bytes()
    assert bounds_gate.run(tree.root, publish=True) == 0
    assert tree.page() in capsys.readouterr().out
    assert source.read_bytes() == before


def test_main_refuses_an_argument_it_does_not_have(capsys):
    assert bounds_gate.main(["--all"]) == 2
    assert "usage: bounds_gate.py" in capsys.readouterr().err


def test_run_reports_findings_on_stderr(tree, capsys):
    (tree.root / "docs/assurance-bounds.md").write_text("stale\n")
    assert bounds_gate.run(tree.root) == 1
    assert "bounds-gate:" in capsys.readouterr().err


# --- the wiring ---------------------------------------------------------------


def test_check_assurance_sh_runs_this_gate():
    """The row's CODE: a `#` in front of it is not a row."""
    text = (ROOT / "scripts/check-assurance.sh").read_text()
    assert gate_lines.runs(text, "scripts/checks/bounds_gate.py")


@pytest.mark.parametrize("damage", ["unpaired", "stripped"])
def test_the_assurance_row_blocks_incomplete_methods(tree, damage):
    shutil.copytree(ROOT / "scripts/checks", tree.root / "scripts/checks")
    source = (ROOT / "scripts/check-assurance.sh").read_text()
    [row] = [line for line in source.splitlines() if line.startswith('run "bundle bounds table"')]

    def run():
        return subprocess.run(
            ["bash", "-ec", 'run() { shift; "$@"; }; ' + row],
            cwd=tree.root, capture_output=True, text=True,
        )

    rel = "assurance/bundle/SEC-FIDO-007.toml"
    before = (tree.root / rel).read_bytes()
    if damage == "unpaired":
        drop_line(tree, rel, "stops_tagged_owners = ")
        reason = "has no `stops_tagged_owners`"
    else:
        tree.strip_bounds(rel, 1)
        reason = "method #1: no named bound"
    bad = run()
    assert bad.returncode == 1 and reason in bad.stderr, bad.stderr
    (tree.root / rel).write_bytes(before)
    good = run()
    assert good.returncode == 0, good.stderr


def test_the_page_is_listed_in_the_docs_nav():
    """A generated page mdBook never renders is one no reader ever sees."""
    assert "assurance-bounds.md" in (ROOT / "docs/SUMMARY.md").read_text()
