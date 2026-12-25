# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""The mutation table `bcd_gate.py` is verified against.

Four gate guards were written in one night and every one of them shipped with a
hole of the same family — a loop over an empty list, an exit code eaten by a
pipe, a rule that only looked at files that already existed. All four were found
by review, none by their author. So this arrives with the guard rather than
after it, and it asserts both directions: the cases that must fire, and the
cases that must **not**, which are the ones that decide whether a guard survives
its first false alarm.

The fixture is a real git history, because the rule is a question about one: the
base is a commit, the span reaches the working tree, and untracked files count.
A `#[cfg(test)]` hook, an inherited-gating sibling, a dev-dependency and an
integration target are all in it for the same reason — each is a shape the tree
produces weekly and none of them may fire.
"""

import pathlib
import subprocess

import pytest

import bcd_gate
import gate_lines

MAIN = """#![no_std]

#[embassy_executor::main]
async fn main(_s: Spawner) {
    let device_release: u16 = 0x0100;
    config.device_release = device_release;
}
"""

LIB = """#![cfg_attr(not(test), no_std)]

mod helper;

pub const WIDTH: usize = 8;

pub const PRODUCT: &str = "cfb-Key Probe";

pub fn judge(byte: u8) -> bool {
    byte < 0x80
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
#[path = "kani.rs"]
mod proofs;
"""

TESTS = """use super::*;

#[path = "sub_tests.rs"]
mod sub_tests;

#[test]
fn judges() {
    assert!(judge(1));
}
"""

MANIFEST = """[package]
name = "cfbk-a"
version = "0.1.0"

[[bin]]
name = "cfbk-a"
path = "src/main.rs"

[dependencies]
minicbor = "2.2"

[dev-dependencies]
hex-literal = "1"
"""

CHANGELOG = """# Changelog

## [Unreleased]

- the first entry. **bcdDevice \u2192 0x0100.**
"""


class Tree:
    """A checkout shaped like this one: a firmware, a crate, a cfg-gated sibling."""

    def __init__(self, root):
        self.root = root
        self.write("firmware/src/main.rs", MAIN)
        self.write("firmware/memory.x", "MEMORY { FLASH : ORIGIN = 0x10000000 }\n")
        self.write("crates/cfbk-a/Cargo.toml", MANIFEST)
        self.write("crates/cfbk-a/src/lib.rs", LIB)
        self.write("crates/cfbk-a/src/helper.rs", "pub fn help() -> u8 { 1 }\n")
        self.write("crates/cfbk-a/README.md", "# cfbk-a\n")
        self.write("firmware/boards/probe.toml", "# a knob\nflash = \"4M\"\n")
        self.write("crates/cfbk-a/src/tests.rs", TESTS)
        self.write("crates/cfbk-a/src/sub_tests.rs", "use super::*;\n")
        self.write("crates/cfbk-a/src/kani.rs", "use super::*;\n")
        self.write("crates/cfbk-a/src/lib_tests.rs", "use super::*;\n")
        self.write("tools/host.py", "print('host only')\n")
        self.write("docs/protocol.md", "# Protocol\n")
        self.write("CHANGELOG.md", CHANGELOG)
        self.git("init", "-q")
        self.git("config", "user.name", "t")
        self.git("config", "user.email", "t@t")
        self.commit("the tree, and 0x0100")

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def append(self, rel, text):
        (self.root / rel).write_text((self.root / rel).read_text() + text)

    def edit(self, rel, old, new):
        """Replace `old` once, failing loudly if the fixture no longer says it."""
        path = self.root / rel
        text = path.read_text()
        assert text.count(old) == 1, f"{rel} does not say {old!r} exactly once"
        path.write_text(text.replace(old, new))

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)

    def commit(self, subject):
        self.git("add", "-A")
        self.git(
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "commit",
            "-q",
            "-m",
            subject,
        )

    def bump(self, to="0x0101"):
        self.edit("firmware/src/main.rs", "0x0100", to)

    def note(self, names="0x0101"):
        """An [Unreleased] entry that NAMES the value, the way every real one does."""
        self.append("CHANGELOG.md", f"- a second entry. **bcdDevice \u2192 {names}.**\n")

    def problems(self, landed_over=("", "")):
        """Audited with no landing debt unless a case asks for one: the fixture
        carries none of this tree's history."""
        was = bcd_gate.LANDED_OVER
        bcd_gate.LANDED_OVER = landed_over
        try:
            return bcd_gate.audit(self.root)[0]
        finally:
            bcd_gate.LANDED_OVER = was


@pytest.fixture
def tree(tmp_path):
    return Tree(tmp_path)


def only(problems, needle):
    """The problems mentioning `needle`, so a message is asserted, not a count."""
    return [p for p in problems if needle in p]


# --- the clean tree, and the real one ----------------------------------------


def test_clean_tree_is_green(tree):
    assert tree.problems() == []


def test_this_checkout_is_green():
    """The control the fixture cannot be: the tree these rules were written for."""
    assert bcd_gate.audit(bcd_gate.ROOT)[0] == []


# --- what reaches the image ---------------------------------------------------


def test_a_code_line_in_a_firmware_crate(tree):
    tree.append("crates/cfbk-a/src/lib.rs", "\npub const EXTRA: u8 = 1;\n")
    assert only(tree.problems(), "pub const EXTRA")


def test_deleted_code_counts_too(tree):
    tree.edit("crates/cfbk-a/src/lib.rs", "pub const WIDTH: usize = 8;\n", "")
    assert only(tree.problems(), "pub const WIDTH")


def test_a_brand_new_untracked_source_file(tree):
    """`git diff` cannot see it; a new module is exactly what this row is for."""
    tree.write("crates/cfbk-a/src/extra.rs", "pub fn extra() -> u8 { 7 }\n")
    assert only(tree.problems(), "crates/cfbk-a/src/extra.rs")


def test_a_non_rust_file_under_firmware(tree):
    tree.append("firmware/memory.x", "/* one more region */\n")
    assert only(tree.problems(), "firmware/memory.x")


def test_a_real_dependency(tree):
    tree.edit("crates/cfbk-a/Cargo.toml", 'minicbor = "2.2"', 'minicbor = "2.3"')
    assert only(tree.problems(), "a table a build reads")


def test_a_plain_module_declaration_is_code(tree):
    """`mod x;` with no cfg pulls a file into the image, hook-shaped or not."""
    tree.write("crates/cfbk-a/src/extra.rs", "pub fn extra() {}\n")
    tree.append("crates/cfbk-a/src/lib.rs", "\nmod extra;\n")
    tree.commit("add the module and its file")
    assert only(tree.problems(), "mod extra;")


def test_a_comment_quoting_the_binding_is_not_the_counter(tree):
    """One line of prose above it used to become the value the guard read."""
    tree.edit(
        "firmware/src/main.rs",
        "    let device_release",
        "    // next release: `let device_release: u16 = 0xFFFF`\n    let device_release",
    )
    tree.append("crates/cfbk-a/src/lib.rs", "\npub const EXTRA: u8 = 1;\n")
    tree.note()
    assert only(tree.problems(), "pub const EXTRA")


def test_an_inner_attribute_does_not_gate_the_module_below_it(tree):
    """`#![cfg_attr(not(test), no_std)]` gated three shipping modules for real."""
    tree.append("crates/cfbk-a/src/helper.rs", "\npub const EXTRA: u8 = 1;\n")
    assert only(tree.problems(), "crates/cfbk-a/src/helper.rs")


def test_making_a_crate_host_testable_is_not_an_image_change(tree):
    """The `#![no_std]` half of the rewrite emits no more than the half replacing it.

    `51fe715f`, `20dcf94e` and `8b254493` are all this shape and all correctly
    unbumped; the row fired on the removed line because it carries no `test`.
    """
    tree.edit(
        "crates/cfbk-a/src/lib.rs", "#![cfg_attr(not(test), no_std)]", "#![no_std]"
    )
    assert tree.problems() == []


def test_dropping_no_std_altogether_still_counts(tree):
    """The excuse is for the attribute, not for whatever replaces it."""
    tree.edit(
        "crates/cfbk-a/src/lib.rs",
        "#![cfg_attr(not(test), no_std)]",
        "pub const LINKED_STD: u8 = 1;",
    )
    assert only(tree.problems(), "LINKED_STD")


def test_a_cfg_attribute_sharing_a_line_with_code(tree):
    """`#[cfg(not(test))] pub const X` ships every byte of the const."""
    tree.append(
        "crates/cfbk-a/src/lib.rs",
        "\n#[cfg(not(test))] pub const TIMEOUT_MS: u32 = 1;\n",
    )
    assert only(tree.problems(), "TIMEOUT_MS")


@pytest.fixture
def inline_tree(tree):
    tree.edit("crates/cfbk-a/src/lib.rs", "pub fn judge", "#[inline]\npub fn judge")
    tree.bump()
    tree.note()
    tree.commit("inline the method and bump its build")
    return tree


def test_coverage_only_inline_rewrite_keeps_the_ordinary_attribute(inline_tree):
    inline_tree.edit("crates/cfbk-a/src/lib.rs", "#[inline]",
                     "#[cfg_attr(not(coverage), inline)]")
    inline_tree.append("crates/cfbk-a/src/lib.rs", "\n// coverage workaround\n")
    assert inline_tree.problems() == []


@pytest.mark.parametrize("replacement", [
    "#[cfg_attr(not(coverage), inline(always))]",
    "#[cfg_attr(coverage, inline)]",
    "#[cfg_attr(not(coverage), inline)] pub const EXTRA: u8 = 1;",
])
def test_other_inline_or_coverage_attributes_still_count(inline_tree, replacement):
    inline_tree.edit("crates/cfbk-a/src/lib.rs", "#[inline]", replacement)
    assert only(inline_tree.problems(), "crates/cfbk-a/src/lib.rs")


def test_coverage_inline_rewrite_does_not_hide_accompanying_code(inline_tree):
    inline_tree.edit("crates/cfbk-a/src/lib.rs", "#[inline]",
                     "#[cfg_attr(not(coverage), inline)]")
    inline_tree.edit("crates/cfbk-a/src/lib.rs", "byte < 0x80", "byte < 0x81")
    assert only(inline_tree.problems(), "byte < 0x80")


def test_inline_text_inside_a_raw_string_is_still_a_changed_value(tree):
    value = 'pub const TEXT: &str = r#"\n#[inline]\n"#;'
    tree.append("crates/cfbk-a/src/lib.rs", "\n" + value + "\n")
    tree.bump()
    tree.note()
    tree.commit("add the text value and bump its build")
    tree.edit("crates/cfbk-a/src/lib.rs", value,
              value.replace("#[inline]", "#[cfg_attr(not(coverage), inline)]"))
    assert only(tree.problems(), "#[inline]")


def test_un_gating_a_test_module_puts_it_in_the_image(tree):
    tree.edit("crates/cfbk-a/src/lib.rs", "#[cfg(test)]\nmod tests;", "pub mod tests;")
    tree.append("crates/cfbk-a/src/tests.rs", "\npub const NOW_SHIPPED: u8 = 1;\n")
    tree.commit("un-gate the test module")
    assert only(tree.problems(), "crates/cfbk-a/src/tests.rs")


def test_whitespace_inside_a_string_literal(tree):
    """`git diff -w` ignored it, and a USB descriptor is made of exactly that."""
    tree.edit("crates/cfbk-a/src/lib.rs", '"cfb-Key Probe"', '"CfbKeyProbe"')
    assert only(tree.problems(), "PRODUCT")


def test_repointing_a_binary_at_another_source_file(tree):
    tree.edit("crates/cfbk-a/Cargo.toml", 'path = "src/main.rs"', 'path = "src/other.rs"')
    assert only(tree.problems(), "a table a build reads")


def test_a_path_git_would_quote(tree):
    """Without `-z` git quotes it, and a quoted path matches no prefix here."""
    tree.write("crates/cfbk-a/src/caf\u00e9.rs", "pub fn cafe() -> u8 { 1 }\n")
    assert only(tree.problems(), "caf")


def test_deleting_the_changelog_is_not_a_way_to_satisfy_the_row(tree):
    (tree.root / "CHANGELOG.md").unlink()
    tree.bump()
    assert only(tree.problems(), "deleting it is not a way")


# --- what does not ------------------------------------------------------------


def test_a_crate_readme(tree):
    """Nothing under these paths `include_str!`s prose, so it reaches no image."""
    tree.append("crates/cfbk-a/README.md", "\nA sentence.\n")
    assert tree.problems() == []


def test_a_comment_in_a_board_knob(tree):
    tree.edit("firmware/boards/probe.toml", "# a knob", "# a knob, explained")
    assert tree.problems() == []


def test_a_board_knob_value(tree):
    tree.edit("firmware/boards/probe.toml", 'flash = "4M"', 'flash = "16M"')
    assert only(tree.problems(), "a table a build reads")




def test_a_doc_comment(tree):
    tree.append("crates/cfbk-a/src/lib.rs", "\n/// A link fix that reaches no image.\n")
    assert tree.problems() == []


def test_an_ordinary_comment(tree):
    tree.append("crates/cfbk-a/src/lib.rs", "\n// why, not what\n")
    assert tree.problems() == []


def test_a_cfg_gated_sibling(tree):
    tree.append("crates/cfbk-a/src/tests.rs", "\n#[test]\nfn more() {}\n")
    assert tree.problems() == []


def test_gating_is_inherited_two_levels_down(tree):
    """`sub_tests.rs` carries no cfg of its own — `tests.rs` already did."""
    tree.append("crates/cfbk-a/src/sub_tests.rs", "\n#[test]\nfn deeper() {}\n")
    assert tree.problems() == []


def test_a_kani_sibling(tree):
    tree.append("crates/cfbk-a/src/kani.rs", "\n#[kani::proof]\nfn p() {}\n")
    assert tree.problems() == []


def test_a_newly_added_cfg_hook(tree):
    """The three lines that hook a sibling in, added at once."""
    tree.append(
        "crates/cfbk-a/src/lib.rs",
        '\n#[cfg(test)]\n#[path = "lib_tests.rs"]\nmod more;\n',
    )
    assert tree.problems() == []


def test_a_sibling_gated_above_a_multi_line_attribute(tree):
    """rustfmt breaks a long `#[allow(…)]` over lines, and the `cfg` above it is
    what gates the module: a test-only change behind it owes no bump."""
    tree.append(
        "crates/cfbk-a/src/lib.rs",
        '\n#[cfg(test)]\n#[allow(\n    clippy::panic,\n    reason = "a fixture"\n)]\n'
        '#[path = "lib_tests.rs"]\nmod more;\n',
    )
    tree.bump()
    tree.note()
    tree.commit("hook the sibling in, and 0x0101")
    tree.append("crates/cfbk-a/src/lib_tests.rs", "\n#[test]\nfn more() {}\n")
    assert tree.problems() == []


def test_a_dev_dependency(tree):
    tree.edit("crates/cfbk-a/Cargo.toml", 'hex-literal = "1"', 'hex-literal = "2"')
    assert tree.problems() == []


def test_an_integration_target(tree):
    tree.write("crates/cfbk-a/tests/it.rs", "#[test]\nfn it() {}\n")
    assert tree.problems() == []


def test_a_host_only_change(tree):
    tree.append("tools/host.py", "print('more')\n")
    assert tree.problems() == []


def test_a_docs_page(tree):
    tree.append("docs/protocol.md", "\nA clarification.\n")
    assert tree.problems() == []


def test_a_compile_time_assertion(tree):
    tree.append("crates/cfbk-a/src/lib.rs", "\nconst _: () = assert!(WIDTH == 8);\n")
    assert tree.problems() == []


def test_a_reindent_counts(tree):
    """`-w` would drop it — and with it a string literal losing its spaces, which
    is what a USB descriptor is. `cargo fmt --check` is its own gate row, so a
    reindent does not arrive on its own here."""
    tree.edit("crates/cfbk-a/src/lib.rs", "    byte < 0x80", "        byte < 0x80")
    assert only(tree.problems(), "byte < 0x80")


def test_a_cfg_attribute_over_shipped_code(tree):
    """`#[cfg(not(kani))]` emits nothing; what it gates is judged on its own lines."""
    tree.edit("crates/cfbk-a/src/lib.rs", "pub fn judge", "#[cfg(not(kani))]\npub fn judge")
    assert tree.problems() == []


def test_a_line_inside_a_cfg_gated_region_is_not_excused(tree):
    """The arm this file gives up, pinned so it stays given up rather than found again.

    A cfg-gated FILE is excused off the module graph; a cfg-gated REGION inside an
    ordinary file is not, because only the attribute line itself is read. So a
    constant the image cannot reach still moves the counter — measured on the real
    tree at 0x0994, and measured for cost too: over 250 commits the line filter
    fires on 51 and exactly ONE of those is excusable this way. Closing it needs a
    cfg-expression evaluator and an item-extent finder in Python, and their failure
    direction is to excuse a line that ships. Wrong the safe way round at 1-in-51
    beats right-with-a-parser that can be wrong the other way.
    """
    tree.append("crates/cfbk-a/src/lib.rs", "\n#[cfg(kani)]\npub const SHRUNK: u8 = 3;\n")
    assert only(tree.problems(), "pub const SHRUNK")


# --- the span, across commits -------------------------------------------------


def test_a_committed_change_with_no_bump(tree):
    tree.append("crates/cfbk-a/src/lib.rs", "\npub const EXTRA: u8 = 1;\n")
    tree.commit("a firmware change that forgot the counter")
    assert only(tree.problems(), "pub const EXTRA")


def test_the_bump_may_arrive_later_in_the_working_tree(tree):
    tree.append("crates/cfbk-a/src/lib.rs", "\npub const EXTRA: u8 = 1;\n")
    tree.commit("a firmware change that forgot the counter")
    tree.bump()
    tree.note()
    assert tree.problems() == []


def test_a_commit_that_only_moves_the_line_is_not_a_bump(tree):
    """`git log -G` matches a mover too; taking it would reset the base."""
    tree.edit("firmware/src/main.rs", "    let device_release", "\n    let device_release")
    tree.commit("reflow main.rs without touching the value")
    tree.append("crates/cfbk-a/src/lib.rs", "\npub const EXTRA: u8 = 1;\n")
    tree.commit("a firmware change that forgot the counter")
    assert only(tree.problems(), "pub const EXTRA")


# --- the counter itself -------------------------------------------------------


def test_the_counter_may_not_go_down(tree):
    tree.bump("0x00FF")
    tree.note()
    assert only(tree.problems(), "it only goes up")


def test_the_counter_may_not_stand_still_across_a_bump_commit(tree):
    """A value re-used from a stale document reads as no bump at all."""
    tree.bump()
    tree.note()
    tree.commit("bump to 0x0101")
    tree.append("crates/cfbk-a/src/lib.rs", "\npub const EXTRA: u8 = 1;\n")
    tree.edit("firmware/src/main.rs", "0x0101", "0x0100")
    assert only(tree.problems(), "it only goes up")


def side_line_merged(tree, merged_value=None):
    """A side line that bumps to 0x0101, merged into a main line that changed code
    without a bump; the merge commit then bumps to `merged_value`, or keeps 0x0101."""
    tree.git("checkout", "-q", "-b", "side")
    tree.append("crates/cfbk-a/src/helper.rs", "\npub fn side() -> u8 { 2 }\n")
    tree.bump()
    tree.note()
    tree.commit("side, and 0x0101")
    tree.git("checkout", "-q", "-")
    tree.append("crates/cfbk-a/src/lib.rs", "\npub const MAIN_ONLY: u8 = 3;\n")
    tree.commit("main, unbumped")
    tree.git("merge", "-q", "--no-ff", "--no-commit", "side")
    if merged_value:
        tree.edit("firmware/src/main.rs", "0x0101", merged_value)
        tree.note(merged_value)
    tree.commit("merge side")


def test_a_merge_that_bumps_is_the_bump(tree):
    """`git log -G` lists no merge unless asked, and the side line's bump read as the
    last one: every change the main line brought through the merge was unbumped."""
    side_line_merged(tree, "0x0102")
    assert tree.problems() == []


def test_a_merge_that_keeps_the_side_lines_number_is_no_bump(tree):
    """A new image under 0x0101, which the side line's build already carried."""
    side_line_merged(tree)
    assert only(tree.problems(), "MAIN_ONLY")


def test_the_binding_renamed_away(tree):
    tree.edit("firmware/src/main.rs", "let device_release: u16", "let rel: u16")
    assert only(tree.problems(), "no longer binds")


def test_a_history_that_never_bumped(tmp_path):
    """An empty history is not a green one: nothing pins what the counter was."""
    (tmp_path / "firmware/src").mkdir(parents=True)
    (tmp_path / "firmware/src/main.rs").write_text(MAIN)
    subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True)
    problems, _ = bcd_gate.audit(tmp_path)
    assert only(problems, "no commit in this history ever changed the counter")


# --- CHANGELOG.md -------------------------------------------------------------


def test_a_bump_with_no_changelog_entry(tree):
    tree.bump()
    assert only(tree.problems(), "has not moved since HEAD")


def test_a_bump_with_a_changelog_entry(tree):
    tree.bump()
    tree.note()
    assert tree.problems() == []


def test_a_changelog_entry_that_names_no_value(tree):
    """The hole three shipped builds went through: the file MOVED and the row was
    green, so `git diff --name-only` said yes to an entry that records nothing."""
    tree.bump()
    tree.append("CHANGELOG.md", "- a second entry\n")
    assert only(tree.problems(), "no line it ADDS reads")


def test_a_changelog_entry_that_names_the_wrong_value(tree):
    """What an `any 0x…` reading of the same rule would pass: the entry names a
    value, just not the one the counter now holds."""
    tree.bump()
    tree.note("0x0100")
    assert only(tree.problems(), "no line it ADDS reads")


def test_the_value_must_be_named_by_a_line_this_span_ADDS(tree):
    """An older entry already spelling the value is not this bump's record — the
    file is append-only, so a whole-file search is satisfied by history."""
    tree.append("CHANGELOG.md", "- an older build. **bcdDevice \u2192 0x0101.**\n")
    tree.commit("an entry that names a value nothing has reached yet")
    tree.bump()
    tree.append("CHANGELOG.md", "- a second entry\n")
    assert only(tree.problems(), "no line it ADDS reads")


def test_a_named_value_in_lower_case(tree):
    """`0x010a` and `0x010A` are one build; only one of them may not be a red row."""
    tree.bump("0x010A")
    tree.note("0x010a")
    assert tree.problems() == []


def test_prose_that_merely_quotes_the_value_is_not_a_record_of_the_bump(tree):
    """The hole the FIRST cut of this rule had, found by driving the row rather
    than the function: an entry whose own bcd line was a placeholder passed,
    because a sentence elsewhere in the same batch happened to mention the hex."""
    tree.bump()
    tree.append(
        "CHANGELOG.md",
        "- a second entry. **bcdDevice \u2192 the manager will fill this in.**\n"
        "  The guard rejects `0x0101` when it stands alone in prose like this.\n",
    )
    assert only(tree.problems(), "no line it ADDS reads")


def test_a_longer_hex_is_not_the_value(tree):
    """`0x0101` is not named by an entry that says `0x01010` — the bound is on the
    right, where a substring test has none."""
    tree.bump()
    tree.note("0x01010")
    assert only(tree.problems(), "no line it ADDS reads")


def test_the_entry_may_arrive_in_the_next_commit(tree):
    """Requiring the same commit would leave the row red until the next bump."""
    tree.bump()
    tree.commit("bump to 0x0101, forgetting the entry")
    assert only(tree.problems(), "has not moved since")
    tree.note()
    assert tree.problems() == []


# --- the debt this row landed with --------------------------------------------


def test_a_landing_debt_that_no_longer_fires(tree):
    """It expires by itself: any bump moves the base and the entry must go."""
    base, _, _ = bcd_gate.bump_commit(tree.root)
    debt = (base[:8], "a span with nothing unbumped in it")
    assert only(tree.problems(landed_over=debt), "nothing is unbumped there any more")


def test_a_landing_debt_whose_base_has_moved(tree):
    assert only(tree.problems(landed_over=("deadbee", "not our base")), "delete the entry")


def test_a_landing_debt_carries_exactly_its_own_span(tree):
    """Everything in the named span is carried, and only that span."""
    base, _, _ = bcd_gate.bump_commit(tree.root)
    debt = (base[:8], "the span under test")
    tree.append("crates/cfbk-a/src/lib.rs", "\npub const EXTRA: u8 = 1;\n")
    assert tree.problems(landed_over=debt) == []
    # The same change with the entry pointing elsewhere is not carried at all.
    assert only(tree.problems(landed_over=("deadbee", "another span")), "pub const EXTRA")


# --- what the guard tells whoever it stopped ----------------------------------


def test_the_guidance_says_what_the_row_actually_asks(tree, monkeypatch, capsys):
    """It read "a firmware-behaviour change bumps …", and that is not the rule.

    The rule is reachability, and the docstring above says so — but a docstring
    is not what a stopped developer reads. Measured over the 281 commits of this
    batch: 9 are `refactor(`, 6 of those fire this row, and **not one bumped**.
    Told they owe a bump for a behaviour change they did not make, an author
    either skips it or writes a CHANGELOG entry that is false by construction.
    """
    tree.append("crates/cfbk-a/src/lib.rs", "\npub const EXTRA: u8 = 1;\n")
    monkeypatch.setattr(bcd_gate, "ROOT", tree.root)
    assert bcd_gate.main() == 1
    printed = capsys.readouterr().out
    assert "behaviour-preserving refactor" in printed, printed
    assert "refactor, no behaviour change" in printed, printed


def test_a_green_run_says_nothing_but_its_summary(tree, monkeypatch, capsys):
    """The control: guidance printed on a clean tree is guidance nobody reads."""
    monkeypatch.setattr(bcd_gate, "ROOT", tree.root)
    assert bcd_gate.main() == 0
    printed = capsys.readouterr().out
    assert printed.startswith("bcd-gate: ok"), printed
    assert "refactor" not in printed, printed


# --- the guard's own wiring ---------------------------------------------------


def test_check_sh_still_runs_the_guard():
    check = (bcd_gate.ROOT / "scripts/check.sh").read_text()
    assert gate_lines.runs(check, "scripts/checks/bcd_gate.py")


def test_the_tests_are_named_after_the_guard():
    """`check.sh` collects `scripts` wholesale, so the name is the registration."""
    here = pathlib.Path(__file__).name
    assert here == f"test_{pathlib.Path(bcd_gate.__file__).stem}.py"
