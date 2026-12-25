#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""Resolve source citations in models, evidence, proof headers and scripts.

Use file.rs::owner[guard] for a decision, file.rs[fn name] for a declaration,
and file.rs::owner[first…last] for a range. A final …} follows the opening
brace to its matching close. Prefix a comment with its comment marker.
Named runner and floor rows keep their file:key syntax.

A citation must have exactly one destination. Its existence says nothing
about the freshness of a proof or whether the claim follows from the code.
"""

import pathlib
import re
import sys
from collections import defaultdict

import gate_lines

ROOT = pathlib.Path(__file__).resolve().parents[2]

EXTS = "rs|sh|txt|py"
# Catch incomplete selectors and leftover numeric references on derived pages too.
CITE = re.compile(
    rf"(?<![\w/.:-])(?P<file>[\w./-]+\.(?:{EXTS}))"
    r"(?:(?:::(?P<owner>\w+))?\["
    r"(?P<quote>(?:[^\]\[\n`]|\[[^\]\[\n`]*\])*)(?P<end>\])?|:\s*\d+)"
    r"|(?<=`):\d+(?=[^`\n]*`)"
)
FN = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|const|unsafe|extern)\s+)*fn\s+(\w+)\b")


def functions(code):
    """Inclusive Rust body ranges. A semicolon inside an array type is not a prototype."""
    for start, line in enumerate(code):
        head = FN.match(line)
        if not head:
            continue
        depth = signature = 0
        for end in range(start, len(code)):
            for char in re.findall(r"[][();{}]", code[end]):
                if not depth:
                    signature += (char in "([") - (char in ")]")
                    if signature:
                        continue
                    if char == ";":
                        break
                depth += (char == "{") - (char == "}")
                if char == "}" and not depth:
                    yield head[1], start, end
                    break
            else:
                continue
            break


class Source:
    def __init__(self, path, text):
        lines = text.split("\n")
        self.scopes = defaultdict(list)
        self.scopes[None] = [(0, len(lines) - 1)]
        if path.endswith(".rs"):
            self.marker = "//"
            masked = gate_lines.rust_code(text)
            # The lexer preserves offsets but blanks newlines inside multiline literals.
            self.code = [masked[m.start():m.end()].rstrip() for m in re.finditer(r"^.*$", text, re.M)]
            for name, start, end in functions(self.code):
                while start and lines[start - 1].lstrip().startswith(("//", "#[")):
                    start -= 1
                self.scopes[name].append((start, end))
        else:
            self.marker = "\\*" if path.endswith(".txt") else "#"
            self.code = ["" if s.lstrip().startswith(self.marker) else s.rstrip() for s in lines]
        self.comments = [
            line.strip().removeprefix(self.marker).lstrip("/").strip()
            if not code and line.lstrip().startswith(self.marker) else ""
            for line, code in zip(lines, self.code)
        ]
        self.matches = {}

    def hits(self, phrase):
        """Keep identifier boundaries, allow whitespace and line wrapping."""
        if phrase not in self.matches:
            comment = phrase.startswith(self.marker)
            words = (phrase.removeprefix(self.marker) if comment else phrase).split()
            if not words:
                return []
            pattern = r"\s+".join(map(re.escape, words))
            if re.match(r"\w", words[0]):
                pattern = r"(?<!\w)" + pattern
            if re.search(r"\w$", words[-1]):
                pattern += r"(?!\w)"
            text = "\n".join(self.comments if comment else self.code)
            self.matches[phrase] = [
                (text.count("\n", 0, m.start()), text.count("\n", 0, m.end()))
                for m in re.finditer(pattern, text)
            ]
        return self.matches[phrase]

    def block_end(self, start, end):
        depth = 0
        for index in range(start, end + 1):
            line = self.code[index]
            if not depth and "{" not in line:
                continue
            depth += line.count("{") - line.count("}")
            if depth <= 0:
                if line.strip() == "}" and index > start:
                    yield index
                break

    def spans(self, owner, quote):
        """All matching line ranges. Even two matches on the same line are ambiguous."""
        quote = quote.replace("\\\\*", "\\*").replace(r'\"', '"')
        left, sep, right = quote.partition("…")
        for start, end in self.scopes.get(owner, ()):
            for first, last in self.hits(left):
                if not start <= first <= last <= end:
                    continue
                if not sep:
                    yield first + 1, last + 1
                elif right == "}":
                    for close in self.block_end(last, end):
                        yield first + 1, close + 1
                else:
                    for low, high in self.hits(right):
                        if last < low <= high <= end:
                            yield first + 1, high + 1


PAGES = (
    pathlib.Path("formal/CfbKeySecurityState.tla"),
    pathlib.Path("formal/CfbKeyAppletSeams.tla"),
    pathlib.Path("formal/CfbKeyStore.tla"),
    pathlib.Path("formal/CfbKeyRetryLattice.tla"),
    pathlib.Path("formal/CfbKeyAdminSurface.tla"),
    pathlib.Path("formal/CfbKeyTrustedDisplay.tla"),
    pathlib.Path("formal/CfbKeyBootHardening.tla"),
    pathlib.Path("formal/CfbKeyTransport.tla"),
    pathlib.Path("formal/CfbKeyAppletPolicies.tla"),
    pathlib.Path("formal/TraceSecurity.tla"),
    pathlib.Path("formal/README.md"),
    pathlib.Path("formal/comutants.toml"),
    pathlib.Path("formal/gen-configs.sh"),
)


CODE_ROOTS = ("crates/", "firmware/", "fuzz/", "tools/", "cfbk-wipe/")
CODE_PAGES_FLOOR = 1
SCRIPT_ROOT = "scripts/"
SCRIPT_PAGES_FLOOR = 1
BUNDLE_ROOT = "assurance/bundle/"
BUNDLE_PAGES_FLOOR = 1
ASSURANCE_ROOT = "assurance/"
ASSURANCE_PAGES_FLOOR = 1


# Citation examples and paths in synthetic test trees.
SCRIPT_EXEMPT = frozenset(
    {
        "scripts/checks/citation_gate.py",
        "scripts/tests/test_citation_gate.py",
        "scripts/tests/test_impact.py",
        "scripts/tests/test_kani_sh.py",
    }
)


PATHS_ONLY = frozenset({"comutants.toml", "CfbKeyAppletPolicies.tla"})

SEARCH = (
    "crates/cfbk-fido/src",
    "crates/cfbk-device/src",
    "crates/cfbk-usb/src",
    "crates/cfbk-fs/src",
    "firmware/src",
)


# Bare vendor.rs in the model names the FIDO applet. Board references use a path.
AMBIGUOUS = {"vendor.rs": ("crates/cfbk-fido/src/vendor.rs", "FIDO backup operations")}
PENDING: dict[str, str] = {}


FLOOR = 25

FLOOR_BY_PAGE = {
    "CfbKeyStore.tla": 9,
    "CfbKeyRetryLattice.tla": 6,
    "CfbKeyAdminSurface.tla": 5,
    "CfbKeyTrustedDisplay.tla": 6,
    "CfbKeyBootHardening.tla": 6,
    "CfbKeyTransport.tla": 5,
    "comutants.toml": 8,
    "CfbKeyAppletPolicies.tla": 3,
    "gen-configs.sh": 1,
    "TraceSecurity.tla": 3,
}


def floor_for(page):
    return FLOOR_BY_PAGE.get(page.name, FLOOR)


def _cites(root, rel):
    text = (root / rel).read_text(errors="replace")
    return CITE.search(text) or ROW.search(text)


def code_pages(root, tracked):
    return tuple(
        pathlib.Path(rel)
        for rel in sorted(tracked)
        if rel.endswith(".rs") and rel.startswith(CODE_ROOTS) and _cites(root, rel)
    )


def script_pages(root):
    """`.py` under [`SCRIPT_ROOT`] that cite code, less [`SCRIPT_EXEMPT`]."""
    return tuple(
        rel
        for rel in sorted(gate_lines.tree_files(root))
        if rel.suffix == ".py"
        and str(rel).startswith(SCRIPT_ROOT)
        and str(rel) not in SCRIPT_EXEMPT
        and _cites(root, rel)
    )


def bundle_pages(root):
    """Every `.toml` directly under [`BUNDLE_ROOT`], citing or not."""
    return tuple(
        rel
        for rel in sorted(gate_lines.tree_files(root))
        if rel.suffix == ".toml" and rel.parent == pathlib.Path(BUNDLE_ROOT.rstrip("/"))
    )


def assurance_pages(root):
    """`.toml` under [`ASSURANCE_ROOT`] outside [`BUNDLE_ROOT`] that cite."""
    bundle = pathlib.Path(BUNDLE_ROOT.rstrip("/"))
    return tuple(
        rel
        for rel in sorted(gate_lines.tree_files(root))
        if rel.suffix == ".toml"
        and str(rel).startswith(ASSURANCE_ROOT)
        and rel.parent != bundle
        and _cites(root, rel)
    )


CHECK_ROW = re.compile(r'\s*(?:run|run_tests)\s+"([^"]*)"')


def check_row(line):
    """The row name `check.sh` prints, or None for a line that is not a row.

    Both helpers name the row with their FIRST argument -- `run() { …; echo
    "== $1 =="; … }` and `run_tests`'s `local name=$1` -- so this reads the same
    string the runner puts in the log.
    """
    found = CHECK_ROW.match(line)
    return found.group(1) if found else None


KEYED = {
    "formal/floors.txt": lambda line: line.split()[0],
    "scripts/check.sh": check_row,
    "scripts/check-assurance.sh": check_row,
}


def row_pattern(keyed):
    """Match named rows, including quotes escaped in TOML basic strings."""
    return re.compile(
        r"(?<![\w/.:-])(?P<file>" + "|".join(re.escape(k) for k in keyed) + r")"
        r':(?:\\?"(?P<quoted>[^"\\\n]+)\\?"|(?P<row>[@A-Za-z][\w*.-]*))'
    )


ROW = row_pattern(KEYED)


def row_lines(text, key):
    """(line number, row key) for every row a keyed table carries, in order."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith(("\\*", "#")):
            continue
        name = key(line)
        if name is not None:
            found.append((number, name))
    return found


def rows_of(text, key):
    """The keys a keyed table offers, comments and blank lines dropped."""
    return {name for _, name in row_lines(text, key)}


def resolve(rel, tracked, page=None):
    """Resolve paths literally and bare names via SEARCH, then a local sibling."""
    if "/" in rel:
        return (rel, None) if rel in tracked else (None, None)
    hits = [f"{d}/{rel}" for d in SEARCH if f"{d}/{rel}" in tracked]
    if len(hits) == 1:
        return hits[0], None
    picked, why = AMBIGUOUS.get(rel, (None, None))
    if picked in hits:
        return picked, None
    # Only now the sibling. Taken FIRST it silently outranked [`AMBIGUOUS`], which
    # exists to stop exactly that: a page in `firmware/src/` citing `vendor.rs`
    # would have got the 197-line file the registry says is not meant, with no
    # complaint. As a tie-break it decides only what nothing else can.
    if page is not None:
        sibling = str(pathlib.PurePosixPath(page).parent / rel)
        if sibling in tracked:
            return sibling, None
    if not hits:
        return None, None
    return hits[0], (
        f"`{rel}` is in {len(hits)} of the search directories"
        f" ({', '.join(hits)}); write the path, or register which one is meant"
        + (f" (registered: {picked}, {why})" if picked else "")
    )


def citations(text):
    for number, line in enumerate(text.splitlines(), 1):
        # A Rust panic location is part of a quoted diagnostic, including its column.
        if re.fullmatch(r"panicked at [\w./-]+\.rs:\d+:\d+:", line):
            continue
        for match in CITE.finditer(line):
            yield number, match


def audit(root):
    """(problems, one-line summary) for how the model cites this checkout."""
    root = pathlib.Path(root)
    tracked = {
        str(rel)
        for rel in gate_lines.tree_files(root)
        if rel.suffix.lstrip(".") in EXTS.split("|")
    }
    sources, problems, total, said, carried = {}, [], 0, set(), set()

    def note(key, complaint):
        """Carry only known exceptions and flag them as soon as they stop applying."""
        if key in PENDING:
            carried.add(key)
        else:
            problems.append(complaint)

    for missing in (d for d in SEARCH if not (root / d).is_dir()):
        problems.append(f"{missing} is in SEARCH but is not a directory any more")
    for rel, key in KEYED.items():
        if rel not in tracked:
            problems.append(
                f"{rel} is in KEYED but the tree does not carry it any more;"
                " every row citation of it would be checked against nothing"
            )
            continue
        at = {}
        for number, name in row_lines((root / rel).read_text(), key):
            at.setdefault(name, []).append(number)
        for name, numbers in sorted(at.items()):
            if len(numbers) > 1:
                problems.append(
                    f"{rel} has {len(numbers)} rows named `{name}`"
                    f" (lines {', '.join(str(n) for n in numbers)}); a citation of"
                    " that key names no one row, so rename one before citing this table"
                )
    derived, scripted = code_pages(root, tracked), script_pages(root)
    bundled, registries = bundle_pages(root), assurance_pages(root)
    for found, floor, where in (
        (derived, CODE_PAGES_FLOOR, "/, ".join(CODE_ROOTS)),
        (scripted, SCRIPT_PAGES_FLOOR, SCRIPT_ROOT),
        (bundled, BUNDLE_PAGES_FLOOR, BUNDLE_ROOT),
        (registries, ASSURANCE_PAGES_FLOOR, ASSURANCE_ROOT),
    ):
        if len(found) < floor:
            problems.append(
                f"{len(found)} code page(s) under {where} cite source,"
                f" under the floor of {floor}: the derivation stopped finding them"
            )
    derived += scripted + bundled + registries
    for page in PAGES + derived:
        if not (root / page).is_file():
            problems.append(f"{page} is gone; the model's citations are unchecked")
            continue
        text = (root / page).read_text(errors="replace")
        here = 0
        for found in ROW.finditer(text):
            here += 1
            rel = found.group("file")
            want = found.group("quoted") or found.group("row")
            if rel not in tracked:
                problems.append(f"{page} cites `{found.group(0)}`, and no such file is in the tree")
            elif want not in rows_of((root / rel).read_text(), KEYED[rel]):
                note(
                    found.group(0),
                    f"{page}: `{found.group(0)}` names no row of {rel};"
                    " the row was renamed or removed, or the key is a comment's",
                )
        for number, found in citations(text):
            here += 1
            name, owner, quote = found["file"], found["owner"], found["quote"]
            written = found[0]
            where = f"{page}:{number}: `{written}`"
            if quote is None:
                problems.append(f"{where} uses a line number; cite a named item or clause")
                continue
            parts = quote.split("…")
            if not found["end"] or len(parts) > 2 or not all(p.strip() for p in parts):
                problems.append(f"{where} is an incomplete source citation")
                continue
            if page.name in PATHS_ONLY and "/" not in name:
                problems.append(f"{where} is a bare name on a page that must write a repo path")
            rel, complaint = resolve(name, tracked, page)
            if complaint:
                if complaint not in said:
                    said.add(complaint)
                    note(name, f"{page}: {complaint}")
                continue
            if not rel:
                problems.append(f"{where}: no such file is in the tree")
                continue
            if rel not in sources:
                sources[rel] = Source(rel, (root / rel).read_text(errors="replace"))
            matches = list(sources[rel].spans(owner, quote))
            if not matches:
                note(written, f"{where} has no match in {rel}")
            elif len(matches) > 1:
                lines = ", ".join(f"{a}-{b}" for a, b in matches)
                problems.append(f"{where} is ambiguous in {rel} (lines {lines})")
        floor = CODE_PAGES_FLOOR if page in derived else floor_for(page)
        if here < floor:
            problems.append(
                f"{page} yielded {here} citations, under the floor of {floor}:"
                " the page stopped citing, or this guard stopped reading it"
            )
        total += here
    for key in sorted(set(PENDING) - carried):
        problems.append(
            f"`{key}` is in PENDING ({PENDING[key]}) but no longer rots; delete the entry"
        )
    debt = f", {len(carried)} carried" if carried else ""
    return problems, (
        f"citation-gate: ok — {total} citations across {len(PAGES)} model pages, "
        f"{len(derived) - len(scripted) - len(bundled) - len(registries)} code pages, "
        f"{len(scripted)} script pages, {len(bundled)} evidence bundles "
        f"and {len(registries)} assurance registries resolve{debt}"
    )


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if argv:
        print("usage: citation_gate.py", file=sys.stderr)
        return 2
    problems, summary = audit(ROOT)
    if problems:
        print("citation-gate:")
        for line in problems:
            print(f"  {line}")
        return 1
    print(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
