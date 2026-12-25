# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""Mutation tests for the model's source references."""

import pathlib
import subprocess

import pytest

import citation_gate as gate
import gate_lines

pytestmark = pytest.mark.assurance
SOURCE = "crates/cfbk-fido/src/clientpin.rs"
CODE = """// SPDX-License-Identifier: AGPL-3.0-only
pub const RETRIES: u8 = 8;

/// Spend one retry.
pub fn spend(byte: u8) -> bool {
    if byte < RETRIES {
        return true;
    }
    false
}

fn peek(byte: u8) -> bool {
    byte < RETRIES
}
"""
GUARD = "clientpin.rs::spend[if byte < RETRIES…}]"
PROOF = "crates/cfbk-fido/src/probe_kani.rs"
SCRIPT = "scripts/formal/probe.py"
BUNDLE = "assurance/bundle/SEC-T-001.toml"
REGISTRY = "assurance/platform.toml"
MODEL = "formal/CfbKeySecurityState.tla"
BOOK = "formal/README.md"
FLOORS = "formal/floors.txt"
RUNNER = "scripts/check.sh"
ASSURANCE = "scripts/check-assurance.sh"


def write(root, path, text):
    dest = root / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(text)


@pytest.fixture
def tree(tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    for folder in gate.SEARCH:
        (tmp_path / folder).mkdir(parents=True, exist_ok=True)
    write(tmp_path, SOURCE, CODE)
    for page in gate.PAGES:
        prefix = "crates/cfbk-fido/src/" if page.name in gate.PATHS_ONLY else ""
        write(tmp_path, page, f"{prefix}{GUARD}\n{prefix}clientpin.rs[const RETRIES]")
    write(tmp_path, PROOF, f"//! {GUARD}")
    write(tmp_path, SCRIPT, f"# {GUARD}")
    write(tmp_path, FLOORS, "\\* A comment\nShipped.cfg GREEN 42\nSolo_*.cfg RED -")
    write(tmp_path, RUNNER, 'run "formal citations" python guard.py\nrun_tests "test (host)" cargo test')
    write(tmp_path, ASSURANCE, 'run "seam trace map" python trace_map.py')
    write(tmp_path, BUNDLE, 'source = "formal/floors.txt:Solo_*.cfg"')
    write(tmp_path, REGISTRY, f'source = "{GUARD}"')
    monkeypatch.setattr(gate, "FLOOR", 2)
    monkeypatch.setattr(gate, "FLOOR_BY_PAGE", {})
    monkeypatch.setattr(gate, "PENDING", {})
    monkeypatch.setattr(gate, "ROOT", tmp_path)
    monkeypatch.setattr(gate.sys, "argv", ["citation_gate.py"])
    return tmp_path


def problems(root, *needles):
    issues, _ = gate.audit(root)
    assert any(all(part in issue for part in needles) for issue in issues), issues


def test_this_checkout_is_green():
    assert gate.audit(gate.ROOT)[0] == []


def test_runner_and_test_discovery():
    check = (gate.ROOT / ASSURANCE).read_text()
    assert gate_lines.runs(check, "scripts/checks/citation_gate.py")
    assert pathlib.Path(__file__).name == f"test_{pathlib.Path(gate.__file__).stem}.py"


def test_real_model_pages_clear_their_own_floors():
    for page in gate.PAGES:
        text = (gate.ROOT / page).read_text()
        assert len(list(gate.citations(text))) >= gate.floor_for(page)
    assert gate.floor_for(pathlib.Path("CfbKeyStore.tla")) < gate.FLOOR
    assert gate.floor_for(pathlib.Path(MODEL)) == gate.FLOOR


def test_line_shift_and_unrelated_edits(tree):
    assert gate.main() == 0
    write(tree, SOURCE, "// shift\n" * 17 + CODE.replace("false", "true"))
    assert gate.main() == 0
    source = gate.Source(SOURCE, (tree / SOURCE).read_text())
    assert list(source.spans("spend", "if byte < RETRIES…}")) == [(23, 25)]


@pytest.mark.parametrize("change", [
    "if byte > RETRIES {",
    "if byte < RETRIES_OTHER {",
    "if true { // if byte < RETRIES {",
    "if true { /* if byte < RETRIES { */",
    'if true { let msg = "if byte < RETRIES {";',
    'if true { let msg = r#"if byte < RETRIES {"#;',
])
def test_guard_changed_or_only_quoted(tree, change):
    write(tree, SOURCE, CODE.replace("if byte < RETRIES {", change))
    problems(tree, GUARD, "no match", SOURCE)
    assert gate.main() == 1


def test_missing_owner_and_clause_moved_to_another_function(tree):
    write(tree, SOURCE, CODE.replace("fn spend", "fn moved"))
    problems(tree, GUARD, "no match")
    write(tree, SOURCE, CODE.replace("byte < RETRIES", "byte > RETRIES", 1))
    write(tree, SCRIPT, "# clientpin.rs::spend[byte < RETRIES]")
    problems(tree, SCRIPT, "no match")


def test_same_name_in_two_impls_must_identify_one_clause(tree):
    write(tree, SOURCE, "impl A {\n" + CODE + "}\nimpl B {\n" + CODE + "}\n")
    problems(tree, GUARD, "ambiguous", "lines 7-9, 23-25")


def test_duplicate_in_one_function(tree):
    write(tree, SOURCE, CODE.replace("    false", "    if byte < RETRIES {\n    }\n    false"))
    problems(tree, GUARD, "ambiguous", "lines 6-8, 9-10")
    assert gate.main() == 1


def test_two_hits_on_one_line_are_ambiguous(tree):
    write(tree, SOURCE, CODE.replace("return true;", "take(); take();"))
    write(tree, SCRIPT, "# clientpin.rs::spend[take()]")
    problems(tree, SCRIPT, "ambiguous", "lines 7-7, 7-7")


def test_ordered_span_and_repeated_end(tree):
    write(tree, SCRIPT, "# clientpin.rs::spend[if byte…return true]")
    assert gate.main() == 0
    write(tree, SOURCE, CODE.replace("false", "return true;"))
    problems(tree, SCRIPT, "ambiguous")
    write(tree, SOURCE, CODE.replace("return true;", "return false;"))
    problems(tree, SCRIPT, "no match")
    write(tree, SOURCE, CODE)
    write(tree, SCRIPT, "# clientpin.rs::spend[return true…if byte]")
    problems(tree, SCRIPT, "no match")


def test_wrapped_signature_array_and_nested_braces():
    text = """trait Probe {
    fn verify(&self);
    fn other(&self) { unrelated() }
}
pub(crate) const fn verify(
    bytes: &[u8; 32],
) -> bool {
    if allowed(bytes) {
        let quoted = r#"{
        }"#;
        if current() {
            return true;
        }
    }
    false
}
"""
    src = gate.Source("file.rs", text)
    assert list(src.spans("verify", "if allowed(bytes)…}")) == [(8, 14)]
    assert list(src.spans("verify", "unrelated")) == []


def test_comments_have_to_be_cited_as_comments(tree):
    write(tree, SCRIPT, "# clientpin.rs::spend[// Spend one retry]")
    assert gate.main() == 0
    write(tree, SCRIPT, "# clientpin.rs::spend[Spend one retry]")
    problems(tree, SCRIPT, "no match")


@pytest.mark.parametrize("bad", [
    "clientpin.rs[]", "clientpin.rs[ ", "clientpin.rs[fn spend", "clientpin.rs[fn…]",
    "clientpin.rs[…RETRIES]", "clientpin.rs[fn…spend…RETRIES]",
])
def test_malformed_reference_is_found_on_a_derived_page(tree, bad):
    write(tree, SCRIPT, "# " + bad)
    problems(tree, SCRIPT, "incomplete")


@pytest.mark.parametrize("numeric", [
    "clientpin.rs:0", "clientpin.rs:4-6", "clientpin.rs: 2,4–6", "`:8`",
    "scripts/check.sh:1", "scripts/formal/probe.py:4", "formal/floors.txt:3",
])
def test_no_numeric_fallback(tree, numeric):
    write(tree, SCRIPT, "# " + numeric)
    problems(tree, SCRIPT, "line number")


def test_urls_diagnostics_and_prose(tree):
    write(tree, BOOK, f"{GUARD} {GUARD}\nhttps://host/foo/bar.rs:120\n`LED_PERIOD_MS`: 250 ms\n"
          "panicked at crates/cfbk-fido/src/clientpin.rs:259:9:")
    assert gate.main() == 0


def test_a_cited_file_and_a_search_directory_must_exist(tree):
    (tree / SOURCE).unlink()
    write(tree, "docs/clientpin.rs", CODE)
    problems(tree, GUARD, "no such file")
    (tree / "firmware/src").rmdir()
    problems(tree, "firmware/src", "not a directory")


def test_qualified_paths_and_ambiguous_basenames(tree):
    write(tree, "firmware/src/clientpin.rs", CODE)
    problems(tree, "clientpin.rs", "in 2 of the search directories")
    write(tree, MODEL, f"{GUARD} {GUARD} firmware/clientpin.rs[fn spend]")
    problems(tree, "firmware/clientpin.rs", "no such file")


def test_paths_only_pages(tree):
    for page in gate.PAGES:
        if page.name in gate.PATHS_ONLY:
            write(tree, page, f"{GUARD} {GUARD}")
            problems(tree, str(page), "bare name")


def test_sibling_and_recorded_disambiguation():
    paths = {"crates/cfbk-fido/src/lib.rs", "crates/cfbk-fs/src/lib.rs"}
    assert gate.resolve("lib.rs", paths, PROOF) == ("crates/cfbk-fido/src/lib.rs", None)
    assert gate.resolve("lib.rs", paths, MODEL)[1]
    vendors = {"crates/cfbk-fido/src/vendor.rs", "firmware/src/vendor.rs"}
    assert gate.resolve("vendor.rs", vendors, "firmware/src/main.rs") == (
        "crates/cfbk-fido/src/vendor.rs", None,
    )


def test_registered_debt_must_still_apply(tree, monkeypatch):
    citation = "clientpin.rs[fn retired]"
    monkeypatch.setattr(gate, "PENDING", {citation: "tracked separately"})
    problems(tree, citation, "no longer rots")
    write(tree, REGISTRY, citation)
    assert gate.main() == 0


def test_model_pages_must_still_cite(tree):
    write(tree, MODEL, GUARD)
    problems(tree, MODEL, "under the floor of 2")
    (tree / MODEL).unlink()
    problems(tree, MODEL, "is gone")


@pytest.mark.parametrize("page", [PROOF, SCRIPT, BUNDLE, REGISTRY])
def test_each_discovered_family_reaches_the_row(tree, page):
    write(tree, page, "clientpin.rs[fn missing]")
    problems(tree, page, "no match")
    assert gate.main() == 1
    (tree / page).unlink()
    problems(tree, "derivation stopped finding")


def test_bundles_are_discovered_even_when_empty(tree):
    write(tree, BUNDLE, "name = 'empty'")
    problems(tree, BUNDLE, "under the floor")
    assert gate.assurance_pages(tree) == (pathlib.Path(REGISTRY),)


def test_fixture_exemptions_and_vendored_sources(tree):
    for rel in (*gate.SCRIPT_EXEMPT, "third_party/other.rs", "docs/other.rs", "tools/silent.sh"):
        write(tree, rel, "missing.rs[fn gone]")
    (tree / "tools/probe.rs").write_bytes(b"// \xff")
    assert gate.main() == 0


@pytest.mark.parametrize("folder", gate.CODE_ROOTS)
def test_all_code_roots(tree, folder):
    write(tree, folder + "proof.rs", "//! clientpin.rs[fn gone]")
    problems(tree, folder + "proof.rs", "no match")


@pytest.mark.parametrize("key", [
    "formal/floors.txt:Solo_*.cfg", 'scripts/check.sh:"test (host)"',
    r'scripts/check.sh:\"formal citations\"', 'scripts/check-assurance.sh:"seam trace map"',
])
def test_named_rows_survive_insertions(tree, key):
    write(tree, BUNDLE, key)
    write(tree, RUNNER, 'run "another" true\n' + (tree / RUNNER).read_text())
    write(tree, FLOORS, "\\* new comment\n" + (tree / FLOORS).read_text())
    assert gate.main() == 0


@pytest.mark.parametrize("key", [
    "formal/floors.txt:A", 'scripts/check.sh:"no such step"', 'scripts/check-assurance.sh:"renamed"',
])
def test_named_rows_must_exist(tree, key):
    write(tree, REGISTRY, key)
    problems(tree, REGISTRY, "names no row")
    assert gate.main() == 1


@pytest.mark.parametrize("path", [FLOORS, RUNNER, ASSURANCE])
def test_keys_are_unique_and_the_table_exists_even_without_citations(tree, path):
    write(tree, BUNDLE, GUARD)
    text = (tree / path).read_text()
    write(tree, path, text + "\n" + text)
    problems(tree, path, "rows named")
    (tree / path).unlink()
    problems(tree, path, "KEYED", "any more")


@pytest.mark.parametrize(("path", "clause"), [
    ("scripts/probe.sh", "emit_config"), ("scripts/probe.py", "def emit_config"),
    ("formal/probe.txt", "expected"), ("crates/cfbk-fido/src/probe.rs", "fn verify"),
])
def test_source_extensions(tree, path, clause):
    write(tree, path, clause)
    write(tree, BUNDLE, f"{path}[{clause}]")
    assert gate.main() == 0
    write(tree, path, "other")
    problems(tree, path, "no match")


def test_unknown_option_is_an_error(tree, monkeypatch):
    monkeypatch.setattr(gate.sys, "argv", ["citation_gate.py", "--relock"])
    assert gate.main() != 0
