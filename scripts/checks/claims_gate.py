#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""Check published property IDs and claims against the registry.

The spelling of a possible ID must be independent of the registry so that
an invented or deleted ID still reaches the check. Keep line offsets when
normalising Markdown. Scope status words to the named property, including
negation, dates and explicit exceptions. The evidence reports and overview
must state the limits of the claim even when the book supplies their tables.
"""

import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]
REGISTRY = pathlib.Path("assurance/properties.toml")

#: A `-` that may carry a hard-wrap. It replaces a normalising join that DELETED
#: the newline, and with it every reported line number after it — measured at 6
#: files and up to 12 lines on `docs/protocol.md`, and a guard whose whole output
#: is a citation cannot ship that. Matching across the break leaves offsets exact.
SOFT = r"-(?:\n[ \t]*)?"


def soft(word: str) -> str:
    """A literal `word` with every `-` allowed to carry a hard-wrap.

    Words only — applied to a PATTERN it rewrites the `-` inside `[A-Z]`, which
    is a character-range error and how this was caught.
    """
    return word.replace("-", SOFT)


#: A registered property id, in the three shapes the registry uses:
#: `SEC-FIDO-001`, the clause rows `SEC-FIDO-006A`, and the liveness rows
#: `SEC-FIDO-L01` — which a pattern anchored on a digit misses, and a test over
#: the registry is what caught that. Narrow on purpose otherwise:
#: `TM-HOST-GATES` and `PLAT-TOOL-004` are other registries' ids and other
#: rules' business.
ID = re.compile(r"\bSEC" + SOFT + r"[A-Z]+" + SOFT + r"[A-Z]?\d+[A-C]?\b")

#: The evidence vocabulary a published sentence may put beside an id. The three
#: the registry actually uses are held against this tuple by a CASE, not by
#: [`vocabulary`], which returns it verbatim — a reviewer read the first version
#: of this comment as a claim the function derives them, and it does not; the
#: rest are §4.2's
#: working classes plus the one §4.3 governs. `PROVEN` is here precisely BECAUSE
#: no row holds it: a word that is no id's status is refused of every id, which
#: is what makes the measured README sentence fall.
#:
#: Longest first, so `PROVEN-SOURCE` is never read as `PROVEN` with a suffix.
CLASSES = (
    "PROVEN-SOURCE",
    "BOUNDED-SOURCE",
    "MEASURED-PLATFORM",
    "BINARY-CHECKED",
    "MODEL-CHECKED",
    "MODELLED-ONLY",
    "ACCEPTED-RISK",
    "TRACE-LINKED",
    "CO-REFUTED",
    "MEASURED",
    "BOUNDED",
    "PROVEN",
)

#: The window: a PARAGRAPH. It was a sentence for one revision and that is how a
#: reviewer broke it in one line — a sentence beginning at column 0 saw only its
#: own line, so "`SEC-FIDO-001` is the authorization property.\nIt is PROVEN on
#: hardware." passed while the same words on one line were refused. Measured, this
#: corpus is hard-wrapped: 14 978 of 29 403 prose lines are 50-95 columns, so
#: whether a false claim was caught depended on where the author's editor wrapped.
PARAGRAPH = re.compile(r"\n\s*\n")

#: Clause boundaries. The em-dash is the load-bearing one, measured: without it
#: `CHANGELOG.md`'s "It closes nothing and moves no status — the row stays
#: `BOUNDED`" reads its neighbour's `nothing` and reddens. A comma splits ONLY
#: before a coordinating conjunction, which is the difference between "will not
#: be re-run, and the row stays BOUNDED" (a new clause, green) and "is not, on
#: any reading of the evidence, BOUNDED" (a parenthetical, refused) — an
#: unconditional comma let the second one through. `|`, `[` and `(` are NOT
#: boundaries: they were, and a markdown link, a parenthesis and a table cell
#: each emptied the run-up and walked a negation past. A newline is not a
#: boundary either — this corpus is hard-wrapped.
CLAUSE = re.compile(r"[.;:!?]|--|—|–|→|,(?=\s*(?:and|but|so|because|which|while|though|yet|or)\b)")

#: An inline HTML tag, removed before the clause is read: `is <em>not</em>
#: BOUNDED` renders as a negation and read as none.
TAG = re.compile(r"<[^>\n]{1,80}>")

#: What flips the POLARITY of a clause about a status. Counted, not merely
#: found, and an ODD count is what denies the row — because the six true
#: sentences an independent review broke the first version with are double
#: negatives: "has not stopped being BOUNDED" and "was never anything but
#: BOUNDED" each carry two flippers and assert the status. Longest first, so
#: `no longer` is one flipper and not `no` plus a word.
#:
#: Evaluated at exactly 11 sites — the ones that would otherwise count as
#: `held`. Of the 34 status words on the 66 pages the other 23 are inside a
#: [`SCOPED`] fragment or in a paragraph naming no registered id, and one of
#: those ("it does not promote MODELLED-ONLY to a proof", `formal/README.md`)
#: does carry a negator. It is true, and it is out of reach either way.
FLIP = re.compile(
    r"\b(?:no longer|no more|nowhere near|anything but|other than|far from"
    r"|short of|yet to|fails? to|failed to|used to be|stops? being"
    r"|stopped being|ceases? being|ceased being|never|neither|nor|not|no"
    r"|hardly|scarcely|barely|without|un|non)\b-?"
    r"|[a-z]n['’]t\b",
    re.I,
)

#: Tense that only reads as another time when it TOUCHES the word. `was` alone
#: is unusable and that is the measurement, not a guess: it reddens "was raised
#: to BOUNDED", "was and still is BOUNDED" and "had already been BOUNDED when
#: the slice opened", all true. Adjacent, none of those fire and "`SEC-FIDO-001`
#: was BOUNDED" still does. One parenthetical is allowed between, because "was,
#: until the revert, BOUNDED" is the shape that escaped adjacency and it is a
#: false claim; a second comma ends it, which is what keeps "was added to the
#: registry, and the row stays BOUNDED" out.
DATED = re.compile(
    r"\b(?:was|were|will be|shall be|will become)(?:\s*,[^,]{0,60},)?\s*$", re.I
)

#: Registered prose that uses the vocabulary as VOCABULARY. A paragraph
#: explaining the status ladder — "a Kani harness names it -> BOUNDED; anything
#: else -> MODELLED-ONLY" — is not a claim about the id that happens to be
#: nearest, and no distance threshold separates the two: measured over this
#: corpus, true copies sit at 4..1128 characters from their id and false ones at
#: 59..1163, which overlap. So they are registered by the fragment carrying them,
#: each with a reason, and a fragment that stops occurring exactly once is a
#: finding — each exception must match once.
SCOPED = {
    (
        "CHANGELOG.md",
        "No\n  configuration names it → `ACCEPTED-RISK`; a Kani harness names it →"
        " `BOUNDED`;\n  anything else → `MODELLED-ONLY`. All **59** rows rebuild"
        " exactly.",
    ): "the status ladder's own derivation, quoted; the words are its VALUES and"
    " the nearest id is an example being classified, not a row being claimed",
    (
        "CHANGELOG.md",
        "the harnesses are named so that they stay: `assurance_gate` forces `BOUNDED`",
    ): "prose about what the gate DOES with the word — the sentence's subject is"
    " the naming rule, not the property beside it",
    (
        "docs/store-refinement.md",
        "`assurance_gate` FORCES `BOUNDED` from a harness function name",
    ): "the same sentence one page over, and the same reading",
    (
        "docs/store-refinement.md",
        "`BOUNDED` there\n  would be a scalar going up while the domain went quietly down.",
    ): "a hypothetical the page argues AGAINST, which is the opposite of a claim"
    " that the row holds it",
}

#: `<!-- name:start -->` … `<!-- name:end -->`, the shape EVERY generator in this
#: tree marks its regions with. Derived from the shape rather than from a list of
#: generators: a list is one more roster to keep, and this row would then read a
#: new generator's output as hand-written prose.
REGION = re.compile(r"<!--\s*([a-z0-9-]+):start\s*-->")

#: A bare integer, for the transcribed-row rule, counted over the line with its
#: IDS BLANKED: the `007` of `SEC-FIDO-007` is a bare integer by every pattern,
#: and counting it took "`SEC-FIDO-007` is MODELLED-ONLY and 2 of 3
#: configurations check it" to three. Three, because the derived vector's
#: narrowest row still carries `cfgs`, `mut` and `co`.
NUMBER = re.compile(r"(?<![\w.])\d+(?![\w.])")
ROW_NUMBERS = 3

DISCLAIMER = "cfb-Key is not formally verified"
REPORT_PAGES = {
    "docs/assurance-case.md",
    "docs/assurance-vector.md",
    "docs/assurance-bounds.md",
    "docs/assurance-matrix.md",
    "docs/platform-assumptions.md",
    "docs/formal.md",
}


def vocabulary(root: pathlib.Path) -> tuple[dict, tuple]:
    """({id: status}, the words a claim may use).

    The statuses come from the registry rather than from [`CLASSES`], and the
    check that [`CLASSES`] still contains them is a test's — a status added to the
    registry and not here would otherwise be a word this row silently stops
    reading, which is the failure the whole file is about.
    """
    registry = tomllib.loads((root / REGISTRY).read_text(encoding="utf-8"))
    status = {
        str(row.get("id")): str(row.get("status"))
        for row in registry.get("property", [])
    }
    return status, CLASSES


def mask_regions(text: str) -> str:
    """`text` with every generated region blanked, newlines kept so a reported
    line number still points where it says."""
    out = text
    for found in REGION.finditer(text):
        end = f"<!-- {found.group(1)}:end -->"
        stop = text.find(end, found.start())
        if stop != -1:
            chunk = text[found.start() : stop + len(end)]
            out = out.replace(chunk, "\n" * chunk.count("\n"), 1)
    return out


def generated_pages(root: pathlib.Path) -> dict[str, str]:
    """{page: the header that exempts it} — DERIVED from the generators.

    Not the phrase in the page's own first bytes, which is what the first version
    read and which nothing checked. Driven on that version: a hand-written page
    exempted itself with `Generated by scripts/checks/no_such_gate.py`, with a REAL
    generator's name over a page it does not write, and with the phrase in
    ordinary prose rather than in a comment — three passes at exit 0. Each
    generator names the file it writes in an `ARTIFACT` constant and its own
    header in `GENERATED_BY`; this is that pair, so a page is exempt only where
    the script that claims it really writes it.
    """
    out = {}
    for name in sorted((root / "scripts/checks").glob("*_gate.py")):
        if name.name.startswith("test_"):
            continue
        source = name.read_text(errors="replace")
        page = re.search(r'^ARTIFACT = pathlib\.Path\("([^"]+)"\)', source, re.M)
        header = re.search(r'^GENERATED_BY = "([^"]+)"', source, re.M)
        if page and header:
            out[page.group(1)] = header.group(1)
    return out


def markdown(root: pathlib.Path) -> list[str]:
    """Include new book pages before staging, excluding ignored local output."""
    listing = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others",
         "--exclude-standard", "--", "*.md"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return sorted(rel for rel in listing.split("\0") if rel and (root / rel).is_file())


def normalise(text: str) -> str:
    """`text` as a reader sees it, for the two rules that read words.

    Markdown emphasis, a zero-width space and the non-ASCII hyphens all render
    identically to what they hide, and each of them walked a literal `PROVEN`
    past the first version: `PRO**VEN**`, `PRO\u200bVEN`, `SEC\u2011FIDO\u2011001`.
    A hyphen at a line end is NOT joined here — [`soft`] lets the patterns cross
    it instead, because joining deleted a newline and every reported line number
    after it was early by one per join (up to 12 on `docs/protocol.md`, and a
    guard whose whole output is a citation cannot ship that). Case is NOT folded, and
    that is measured rather than lazy: over this corpus a case-insensitive
    vocabulary reports 45 refusals, and almost every one is an ordinary word —
    "measured", "co-refuted" — so the rule reads the SHOUTED forms the registry
    uses and a lower-case `proven` in prose stays prose.
    """
    text = text.replace("\u200b", "").replace("\u2011", "-").replace("\u2010", "-")
    # `*` and a backtick only. `_` is markdown emphasis too and stripping it was
    # measured to be worse than the hole it closes: it turns
    # `Generated by scripts/checks/evidence_gate.py` into `evidencegate.py`, which
    # un-exempted all three generated pages at once. A `PRO_VEN_` bypass is left
    # open and said so here rather than paid for that way.
    return re.sub(r"[*`]", "", text)


#: How far into a page its generator's header must appear. The first bytes,
#: because further down it is prose that MENTIONS a generator rather than the
#: marker one writes. Named rather than typed at the comparison because
#: `platform_gate.py` asks this same question of an evidence path, and a second
#: literal there would be a second answer to it.
HEADER_WINDOW = 600


def is_generated(rel: str, text: str, exempt: dict[str, str]) -> bool:
    """Whether `rel` really is the page its claimed generator writes.

    Two halves, and the KEY alone is the weaker one: [`generated_pages`] says
    which page a `*_gate.py` CLAIMS, and this adds that the page agrees, by
    carrying that generator's own header. Split out of [`corpus`] because
    `platform_gate.hand_written` asked the same mapping the same question and
    read only the key — strictly weaker over the same data, so a page a
    generator names and does not write was evidence there and prose here.

    `text` is already [`normalise`]d, and the caller passes the copy it has: a
    second read to normalise again is how the two halves come to disagree.
    """
    header = exempt.get(str(rel))
    return bool(header) and header in text[:HEADER_WINDOW]


def corpus(root: pathlib.Path) -> list[tuple[str, str]]:
    return [
        (rel, normalise((root / rel).read_text(errors="replace"))) for rel in markdown(root)
    ]


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def run_up(chunk: str, at: int, floor: int) -> str:
    """The clause that GOVERNS the status word at `at`.

    `floor` is the attributed id's end when the id precedes the word, so a run-up
    never reaches back past the subject it is about; 0 when the word comes first
    and the id is the fallback behind it. A WORD window stood here for one
    revision and it was inert — the shipped corpus reports the same 0 findings at
    every width from 1 to 14, so the clause split is what bounds this, and a knob
    no measurement can move is a knob whose mutant nothing kills.
    """
    return CLAUSE.split(TAG.sub(" ", chunk[floor:at]))[-1]


def flat(word: str) -> str:
    """A vocabulary match with the hard wrap [`soft`] let it cross taken back out.

    Without it `MODELLED-\nONLY` compares unequal to its own registry status and
    the true copy is reported as a copy of nothing — the exact inversion this row
    exists to refuse, introduced by the fix for the line numbers and caught by
    the case that drives both directions.
    """
    return "".join(word.split())


def denied(clause: str) -> str | None:
    """The marker that makes `clause` not ASSERT the status in it, or None."""
    flips = FLIP.findall(clause)
    if len(flips) % 2:
        return flips[-1].strip()
    dated = DATED.search(clause)
    return dated.group(0).strip() if dated else None


def audit(root: pathlib.Path) -> tuple[list[str], str]:
    root = pathlib.Path(root)
    findings: list[str] = []
    status, words = vocabulary(root)
    vocab = re.compile(r"\b(" + "|".join(soft(w) for w in words) + r")\b")
    pages = corpus(root)
    for missing in sorted(REPORT_PAGES - {rel for rel, _ in pages}):
        findings.append(f"{missing}: missing assurance page")

    scoped = {(rel, frag): 0 for rel, frag in SCOPED}
    held = rows = 0
    for rel, text in pages:
        exempt = []
        for (page, fragment) in SCOPED:
            if page != rel:
                continue
            # Normalised the same way the text is, so a fragment may be quoted
            # from the page as written rather than as this rule reads it.
            needle = normalise(fragment)
            at = text.find(needle)
            if at != -1:
                scoped[(page, fragment)] = text.count(needle)
                exempt.append((at, at + len(needle)))
        cursor = 0
        for chunk in PARAGRAPH.split(text):
            base = text.find(chunk, cursor)
            cursor = base + len(chunk) if base != -1 else cursor
            # [`flat`] on the ID for the reason its docstring gives about the
            # STATUS word, and measured the same way: raw, `SEC-\nSTORE-002`
            # compares unequal to its own row, the span is dropped, and
            # "`SEC-\nSTORE-002` is PROVEN" is EXIT=0 on a corpus that wraps.
            spans = [
                (m.start(), m.end(), flat(m.group(0)))
                for m in ID.finditer(chunk)
                if flat(m.group(0)) in status
            ]
            if not spans:
                continue
            for word in vocab.finditer(chunk):
                where = max(base, 0) + word.start()
                if any(a <= where < b for a, b in exempt):
                    continue
                # The nearest id that PRECEDES the word, and the nearest overall
                # only when none does. Not the union over the paragraph: that let
                # two ids lend each other their statuses — "`SEC-FIDO-001` is
                # MODELLED-ONLY and `SEC-STORE-005` is BOUNDED" has both halves
                # backwards and scored TWO true copies. And not the nearest in
                # either direction: a LIST after a claim steals it, measured on
                # "`SEC-STORE-002` rises to BOUNDED. `SEC-STORE-001`, … stay
                # MODELLED-ONLY", where the first name of the list is two
                # characters from a word that is about the id before it. English
                # puts the subject first; the fallback covers a word in a heading
                # over a body that names the id.
                before = [s for s in spans if s[1] <= word.start()]
                subject = min(
                    before or spans,
                    key=lambda s: min(abs(s[0] - word.end()), abs(word.start() - s[1])),
                )
                near = subject[2]
                said = flat(word.group(0))
                if said == status[near]:
                    # Negation and dates can reverse a claim even when the status matches.
                    floor = subject[1] if subject[1] <= word.start() else 0
                    twist = denied(run_up(chunk, word.start(), floor))
                    if not twist:
                        held += 1
                        continue
                    findings.append(
                        f"{rel}:{line_of(text, where)}: says `{said}`"
                        f" beside {near} under `{twist}` — that IS the"
                        " registered status and the sentence does not assert it,"
                        " so a negated or re-dated restatement reads as a copy"
                        " here and as the opposite to a reader"
                    )
                    continue
                findings.append(
                    f"{rel}:{line_of(text, where)}: says `{said}` beside"
                    f" {near}, whose registered status is {status[near]} — a"
                    " hand-written status is a copy, and this one is not a copy of"
                    " anything"
                )
        # Per OCCURRENCE and not per paragraph: an orphan needs no subject, no
        # clause and no window, so it is the one rule here that cannot depend on
        # where an editor wrapped. [`ID`] and not a second pattern — a case
        # fullmatches every registry row against it, and the breadth this needs
        # is the direction no row can witness (docstring).
        for found in ID.finditer(text):
            name = flat(found.group(0))
            if name in status:
                continue
            findings.append(
                f"{rel}:{line_of(text, found.start())}: names {name}, which no"
                " registry row holds — the id is the whole of what a published"
                " claim points at, so one pointing nowhere cannot be held to a"
                " status, and the sentence around it is unfalsifiable instead of"
                " merely false"
            )

        for number, line in enumerate(text.splitlines(), 1):
            if not (ID.search(line) and vocab.search(line)):
                continue
            bare = NUMBER.findall(ID.sub(" ", line))
            if len(bare) < ROW_NUMBERS:
                continue
            rows += 1
            findings.append(
                f"{rel}:{number}: an id, a status and {len(bare)}"
                " bare numbers on one line is a transcribed row of the derived"
                " evidence vector — it belongs to the generator that derives it,"
                " because the status half can stay true while a column rots"
            )

        if rel in REPORT_PAGES and DISCLAIMER.lower() not in re.sub(r"[*_`]", "", text).lower():
            findings.append(f"{rel}: does not say {DISCLAIMER!r}")

    for (page, fragment), seen in sorted(scoped.items()):
        if seen != 1:
            findings.append(
                f"{page}: the registered fragment {fragment.splitlines()[0][:48]!r}"
                f" occurs {seen} time(s) — an exemption that stopped matching"
                " exempts nothing and hides whatever moved into its place, and a"
                " second copy is the rot this rule is about wearing an exemption"
            )

    summary = (
        f"claims-gate: ok — {len(pages)} published page(s), {held} hand-written"
        f" status(es) held against the registry, {rows} transcribed row(s)"
    )
    return findings, summary


def main() -> int:
    findings, summary = audit(ROOT)
    if findings:
        print("claims-gate:", file=sys.stderr)
        for finding in findings:
            print(f"  {finding}", file=sys.stderr)
        print(
            "\nA published status is a claim, and the registry is the only place"
            "\nthis tree decides one. Generate the sentence, or make it true.",
            file=sys.stderr,
        )
        return 1
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
