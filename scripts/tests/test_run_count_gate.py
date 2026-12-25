# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""Recording, validation and publication of TLC results."""

import datetime
import os
import pathlib
import subprocess

import pytest

import gate_lines
import run_count_gate

pytestmark = pytest.mark.assurance

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: A runner that answers only the pure query, which is all the gate asks of it.
RUN_TLC = """\
#!/usr/bin/env bash
[ "${1:-}" = "--tiers" ] || { echo "fixture runner: only --tiers" >&2; exit 2; }
echo "safety: Shipped.cfg Mut_BugFooOpens.cfg"
echo "liveness: Liveness.cfg"
"""

FLOORS = """\
\\* the fixture's verdict registry
Shipped.cfg     GREEN   100
Liveness.cfg    GREEN   10      12g
Mut_*.cfg       RED     -
"""

MINI = """\
---- MODULE Mini ----
CONSTANTS BugFooOpens, BugBarOpens
Init == TRUE
====
"""

COMUTANTS = """\
pending_floor = 0
phase2_count = 2

[comutant.BugFooOpens]
status = "patch"
expect = "killed"

[comutant.BugBarOpens]
status = "unreachable"
evidence = "no such door"
"""

#: `TypeOK` is in it on purpose: the published count is the security properties,
#: and a type invariant is not one of them.
SHIPPED_CFG = """\
SPECIFICATION Spec
INVARIANTS
    TypeOK
    FooStaysClosed
    BarNeverOpens
SYMMETRY Symm
"""

MATRIX_SAFETY = (
    "Shipped.cfg      GREEN                 states=4000  distinct=200 depth=6  600s\n"
    "Mut_BugFooOpens.cfg RED: FooStaysClosed states=90    distinct=40  depth=4  7s"
)
MATRIX_LIVENESS = "Liveness.cfg     GREEN                 states=900   distinct=44  depth=9  300s"


def after_shipped(when):
    start = datetime.datetime.fromisoformat(when)
    return str(start + datetime.timedelta(seconds=600))


#: What TLC said about the same three rows, in TLC's words — the second account
#: `check_tlc` holds the matrix to. Each clock is a little under the runner's,
#: because the runner's brackets the JVM, and each line opens with the banner and
#: the start time: they are the only second source the provenance fields have.
def tlc_kept(when, workers=2, cores=1):
    head = f"with {workers} workers on {cores} cores (Some OS {os.uname().machine})"
    return {
        "safety": (
            f"Shipped.cfg {head} Starting... ({when}) 4000 states generated, 200 distinct"
            " states found, 0 states left on queue. The depth of the complete state graph"
            " search is 6. Finished in 09min 58s\n"
            f"Mut_BugFooOpens.cfg {head} Starting... ({after_shipped(when)}) 90 states generated, 40"
            " distinct states found, 0 states left on queue. The depth of the complete"
            " state graph search is 4. Finished in 06s"
        ),
        "liveness": (
            f"Liveness.cfg {head} Starting... ({when}) 900 states generated, 44 distinct"
            " states found, 0 states left on queue. The depth of the complete state graph"
            " search is 9. Finished in 04min 59s"
        ),
    }

def a_minute_from_now():
    """The fixture's runs happen just AFTER its own commit, because `--record`
    refuses a run of a tree younger than itself. A hard-coded stamp made every
    `--record` case fail that check instead of the one it was written for."""
    later = datetime.datetime.now() + datetime.timedelta(minutes=1)
    return later.strftime("%Y-%m-%d %H:%M:%S")


#: One per configuration, the way `formal/out/` holds them. The banner and the
#: start line are what `provenance` reads, so they carry this machine's own arch:
#: a fixture that hard-coded one would pass on that machine and nowhere else.
def tlc_log(states, distinct, depth, finished, workers=2, cores=1, when=None):
    when = when or a_minute_from_now()
    return (
        "TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)\n"
        f"Running breadth-first search Model-Checking with fp 21 and seed 1 with {workers}"
        f" workers on {cores} cores with 3641MB heap and 64MB offheap memory (Some OS"
        f" {os.uname().machine}, Azul Systems, Inc. 1.8.0_492, MSBDiskFPSet, DiskStateQueue).\n"
        f"Starting... ({when})\n"
        "Model checking completed. No error has been found.\n"
        f"{states} states generated, {distinct} distinct states found, 0 states left on queue.\n"
        f"The depth of the complete state graph search is {depth}.\n"
        f"Finished in {finished} at ({when})\n"
    )


def logs(when=None, **kw):
    """The three logs of one fixture run, built per call so their start time is
    always after the fixture's own commit."""
    when = when or a_minute_from_now()
    return {
        "Shipped": tlc_log(4000, 200, 6, "09min 58s", when=when, **kw),
        "Mut_BugFooOpens": tlc_log(90, 40, 4, "06s", when=after_shipped(when), **kw),
        "Liveness": tlc_log(900, 44, 9, "04min 59s", when=when, **kw),
    }

class Tree:
    """A checkout shaped like this one, small enough to break one rule at a time."""

    def __init__(self, root):
        self.root = pathlib.Path(root)
        #: One stamp for the whole fixture: the logs, the record's `date` and the
        #: kept lines are three copies of it, and the gate now holds them equal.
        self.when = a_minute_from_now()
        self.write("formal/run-tlc.sh", RUN_TLC)
        (self.root / "formal/run-tlc.sh").chmod(0o755)
        self.write("formal/floors.txt", FLOORS)
        self.write("formal/Mini.tla", MINI)
        self.write("formal/comutants.toml", COMUTANTS)
        for cfg in ("Shipped.cfg", "Mut_BugFooOpens.cfg", "Liveness.cfg"):
            self.write(f"formal/{cfg}", SHIPPED_CFG)
        for name, text in logs(when=self.when).items():
            self.write(f"formal/out/{name}.log", text)
        self.write("formal/README.md", "# Models\n")
        self.write("docs/formal.md", "# Formal model\n")
        self.write(".gitignore", "/formal/out/*\n")
        self.git("init", "-q")
        self.commit("the tree the runs are about")
        self.write("formal/runs.toml", self.record())

    # --- the fixture's own mechanics -----------------------------------------

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def read(self, rel):
        return (self.root / rel).read_text()

    def edit(self, rel, old, new):
        """Replace `old` once, failing loudly if the fixture no longer says it."""
        text = self.read(rel)
        assert text.count(old) == 1, f"{rel} does not say {old!r} exactly once"
        self.write(rel, text.replace(old, new))

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)

    def commit(self, subject):
        self.git("add", "-A")
        self.git(
            "-c", "user.name=t", "-c", "user.email=t@example.invalid",
            "commit", "-q", "-m", subject,
        )

    def head(self):
        done = subprocess.run(
            ["git", "-C", str(self.root), "rev-parse", "HEAD"],
            check=True, capture_output=True, text=True,
        )
        return done.stdout.strip()

    def record(self, safety=None, liveness=None, commit=None, drop="", tlc=None):
        out = run_count_gate.HEADER
        kept = tlc_kept(self.when)
        for tier, matrix, summary in (
            ("safety", safety or MATRIX_SAFETY, kept["safety"]),
            ("liveness", liveness or MATRIX_LIVENESS, kept["liveness"]),
        ):
            out += "\n[[run]]\n"
            for key, value in (
                ("tier", tier),
                ("command", f"./formal/run-tlc.sh {tier}"),
                ("date", self.when.split()[0]),
                ("commit", commit or self.head()),
                ("host", "a fixture (1 core)"),
                ("workers", 2),
            ):
                if key != drop:
                    out += f"{key} = {run_count_gate.quoted(value)}\n"
            out += f'matrix = """\n{matrix}\n"""\n'
            if drop != "tlc":
                out += f'tlc = """\n{summary if tlc is None else tlc}\n"""\n'
        return out

    def report(self):
        problems, text = run_count_gate.audit(self.root, publish=True)
        assert not problems, problems
        return text

    def problems(self):
        return run_count_gate.audit(self.root)[0]

    def summary(self):
        return run_count_gate.audit(self.root)[1]


@pytest.fixture
def tree(tmp_path, fixture_registries):
    return Tree(tmp_path)


def only(problems, needle):
    """The problems mentioning `needle`, so a message is asserted, not a count."""
    return [p for p in problems if needle in p]


#: The fixture's own Results grouping: three configurations, two lines, so the
#: closed world can be broken in one direction at a time.
GROUPS = (
    ("`Shipped.cfg` — the tree as it stands", ("Shipped.cfg",)),
    ("`Mut_*.cfg` — mutant against the whole invariant set", ("Mut_*.cfg",)),
    ("`Liveness.cfg` — the temporal half", ("Liveness.cfg",)),
)


@pytest.fixture
def fixture_registries(monkeypatch):
    monkeypatch.setattr(run_count_gate, "TABLE_GROUPS", GROUPS)


# --- the clean tree --------------------------------------------------------


def test_the_fixture_is_green(tree):
    """Without this every case below could be passing on a tree that is broken
    for some other reason."""
    assert tree.problems() == []


def test_the_summary_counts_what_it_says(tree):
    assert "2 recorded tier run(s), 3 of 3 configuration(s) observed" in tree.summary()


def test_the_real_checkout_is_green():
    """The other direction, on the tree this actually guards."""
    assert run_count_gate.audit(ROOT)[0] == []


# --- the record: is it a run of THIS tier ----------------------------------


def test_a_configuration_the_tier_lists_and_no_run_covers(tree):
    tree.write("formal/runs.toml", tree.record(safety=MATRIX_SAFETY.splitlines()[0]))
    assert only(tree.problems(), "are in no recorded run"), tree.problems()


def test_a_recorded_row_the_tier_no_longer_lists(tree):
    tree.write(
        "formal/runs.toml",
        tree.record(safety=MATRIX_SAFETY + "\nGone.cfg  GREEN  states=1 distinct=1 depth=1 1s"),
    )
    assert only(tree.problems(), "Gone.cfg is recorded and the tier no longer lists it")


def test_the_model_moved_under_the_recorded_run(tree):
    """The gate reads model CONTENT for two things only -- the `Bug*` switch
    names and `Shipped.cfg`'s `INVARIANTS` -- so an edit that changes the state
    space without moving the roster or the floors left every published count
    stale and the row green. The record carries the commit, and this is the
    question that lets the row ask."""
    tree.write("formal/Mini.tla", MINI.replace("Init == TRUE", "Init == TRUE /\\ TRUE"))
    assert only(tree.problems(), "formal/Mini.tla has moved since")


def test_a_comment_in_the_model_is_not_the_model(tree):
    """These modules carry `file.rs:NNN` citations that `citation_gate.py`
    re-anchors every time the code under them moves. Driven against a real
    commit: a name-only diff called six modules changed over an edit that
    refreshed nothing but line numbers, and the row went red."""
    tree.write("formal/Mini.tla", MINI.replace(
        "Init == TRUE", "\\* the note above this line moved with the code\nInit == TRUE"))
    assert not only(tree.problems(), "has moved since"), tree.problems()


def test_a_page_beside_the_model_is_not_the_model(tree):
    """A documentation edit alone leaves the measured model unchanged."""
    tree.write("formal/README.md", tree.read("formal/README.md") + "\nA later note.\n")
    assert not only(tree.problems(), "has moved since")


def test_a_row_recorded_twice(tree):
    tree.write("formal/runs.toml", tree.record(safety=MATRIX_SAFETY + "\n" + MATRIX_SAFETY.splitlines()[0]))
    assert only(tree.problems(), "Shipped.cfg recorded 2 times")


def test_a_verdict_the_floors_no_longer_allow(tree):
    tree.edit("formal/floors.txt", "Shipped.cfg     GREEN   100", "Shipped.cfg     RED     -")
    assert only(tree.problems(), "recorded GREEN and formal/floors.txt now requires RED")


def test_a_distinct_count_under_its_floor(tree):
    tree.edit("formal/floors.txt", "Shipped.cfg     GREEN   100", "Shipped.cfg     GREEN   9999")
    assert only(tree.problems(), "recorded 200 distinct, under the 9999")


def test_a_row_the_runner_itself_marked(tree):
    tree.write(
        "formal/runs.toml",
        tree.record(safety=MATRIX_SAFETY.replace(" 7s", " 7s  !! expected GREEN")),
    )
    assert only(tree.problems(), "!! expected GREEN` — a failed row is not a published result")


def test_a_run_with_no_provenance(tree):
    tree.write("formal/runs.toml", tree.record(drop="host"))
    assert only(tree.problems(), "no host — a result with no provenance")


def test_a_commit_that_is_not_an_object_name(tree):
    tree.write("formal/runs.toml", tree.record(commit="yesterday"))
    assert only(tree.problems(), "is not a full 40-character object name")


def test_a_commit_from_another_repository(tree):
    tree.write("formal/runs.toml", tree.record(commit="0" * 40))
    assert only(tree.problems(), "is not in the history of HEAD")


def test_a_local_object_outside_the_branch_will_be_missing_in_ci(tree):
    head = tree.head()
    tree.commit("old tip before a rebase")
    old = tree.head()
    tree.git("checkout", "--detach", head)
    tree.git("cat-file", "-e", old)
    tree.write("formal/runs.toml", tree.record(commit=old))
    assert len(only(tree.problems(), "is not in the history of HEAD")) == 2
    assert run_count_gate.run(tree.root, ["--report"]) == 1


# --- the matrix against TLC's own account of the same run -------------------
#
# The record was the hole under the whole row: `states`, `depth` and the wall
# clock were held against nothing at all and `distinct` only from below, so
# editing two fields and running `--write` restored six published sentences to
# the exact defect this gate is named after, green. One case per field, in the
# direction rot takes — a number made SMALLER, which is what a stale copy is.


def test_a_distinct_count_the_log_contradicts(tree):
    tree.edit("formal/runs.toml", "distinct=200", "distinct=48")
    assert only(tree.problems(), "recorded distinct=48 and TLC's own summary says 200")


def test_a_states_count_the_log_contradicts(tree):
    tree.edit("formal/runs.toml", "states=4000", "states=400")
    assert only(tree.problems(), "recorded states=400 and TLC's own summary says 4000")


def test_a_depth_the_log_contradicts(tree):
    tree.edit("formal/runs.toml", "depth=6 ", "depth=2 ")
    assert only(tree.problems(), "recorded depth=2 and TLC's own summary says 6")


def test_a_wall_clock_under_the_one_tlc_timed_itself_at(tree):
    """The measured attack: `1869s` retyped `539s` republished half an hour of
    exhaustive checking as nine minutes. The runner's clock brackets the JVM, so
    it can only ever be the larger of the two."""
    tree.edit("formal/runs.toml", "depth=6  600s", "depth=6  120s")
    assert only(tree.problems(), "and this one is -478s")


def test_a_wall_clock_further_over_it_than_a_jvm_starts_in(tree):
    tree.edit("formal/runs.toml", "depth=6  600s", "depth=6  9000s")
    assert only(tree.problems(), f"belongs in 0..{run_count_gate.CLOCK_SLACK}s")


@pytest.mark.parametrize("clock, over", (("628s", False), ("629s", True)))
def test_the_per_row_gap_is_bounded_where_it_says(tree, clock, over):
    """Written with the boundary spelled out rather than computed from the
    constant: `CLOCK_SLACK` at 3000 was a surviving mutant, because the case
    above uses a gap of 8402 and passes at either value. TLC timed this row at
    598 s, so 628 is exactly the bound and 629 is one over."""
    tree.edit("formal/runs.toml", "depth=6  600s", f"depth=6  {clock}")
    assert bool(only(tree.problems(), "belongs in 0..")) is over, tree.problems()


def test_one_configuration_with_two_kept_summaries(tree):
    """The finding existed and nothing drove it: a second line for one
    configuration silently replaced the first, so a row could be given a summary
    that is not its own with the real one left in the file above it."""
    tree.write("formal/runs.toml", tree.record(
        tlc=tlc_kept(tree.when)["safety"] + "\n"
        + tlc_kept(tree.when)["safety"].splitlines()[0].replace("4000 states", "40 states")))
    assert only(tree.problems(), "Shipped.cfg has two TLC summaries")


def test_a_row_with_no_tlc_summary_at_all(tree):
    tree.edit("formal/runs.toml", "Shipped.cfg with 2 workers", "Other.cfg with 2 workers")
    problems = tree.problems()
    assert only(problems, "Shipped.cfg is in the matrix and TLC's own summary of it is not")
    assert only(problems, "TLC's summary of Other.cfg is kept and the matrix has no such row")


def test_the_tlc_block_emptied_rather_than_deleted(tree):
    """The table-EMPTIED half. A block dropped whole is a missing key and reads
    as one; a block left in place with nothing in it is the same hole wearing the
    field's own name, and it is the form this tree has actually shipped."""
    tree.write("formal/runs.toml", tree.record(tlc=""))
    assert len(only(tree.problems(), "TLC's own summary of it is not")) == 3


def test_the_tlc_block_dropped_whole(tree):
    tree.write("formal/runs.toml", tree.record(drop="tlc"))
    assert only(tree.problems(), "no tlc — a result with no provenance")


def test_a_kept_line_that_is_not_a_tlc_summary(tree):
    tree.edit("formal/runs.toml", "Shipped.cfg with 2 workers", "Shipped.cfg went well with 2 workers")
    assert only(tree.problems(), "is not a TLC summary line")


def test_a_question_mark_must_mean_tlc_printed_nothing(tree):
    """`?` is the runner's spelling of "no such field", and TLC leaves both halves
    out on a run that died on an initial state — two rows of the recorded safety
    tier are exactly that. So the two accounts have to agree about ABSENCE, or the
    field with no number is the one field nothing checks."""
    tree.edit("formal/runs.toml", "states=4000", "states=?")
    assert only(tree.problems(), "recorded states=? and TLC's own summary says 4000")


def test_a_tier_whose_rows_all_sit_at_the_per_row_bound(tree):
    """The bound above is per row and the published sentence ADDS THEM UP: every
    row at its own TLC clock plus the slack put the legal safety total at
    [3064..8914] s against a recorded 3225, and `3225 s` was republished as
    `8914 s` with `--write` and the row both at exit 0."""
    tree.write("formal/runs.toml", tree.record(
        safety=MATRIX_SAFETY.replace("depth=6  600s", "depth=6  628s")
                            .replace("depth=4  7s", "depth=4  36s")))
    assert only(tree.problems(), "longer than TLC timed them, over the"), tree.problems()


def test_one_cold_row_in_a_tier_is_not_over_the_summed_bound(tree):
    """The other direction, and why `CLOCK_SLACK` is added on top of the per-row
    budget: a single cold page cache is what the per-row slack is FOR, and a
    two-row tier would otherwise have no room for it at all."""
    tree.write("formal/runs.toml", tree.record(
        safety=MATRIX_SAFETY.replace("depth=6  600s", "depth=6  620s")))
    assert not only(tree.problems(), "longer than TLC timed them")


@pytest.mark.parametrize("field, typed", (
    ("date", '"1999-01-01"'),
    ("workers", "97"),
    ("host", '"a Cray-1 (4096 cores)"'),
))
def test_a_provenance_field_the_banner_contradicts(tree, field, typed):
    """These three had no second source at all — each was driven to an absurd
    value with `--write` and the row both at exit 0 — and TLC printed all three,
    in the banner and the start line `--record` already parsed and threw away."""
    kept = tree.read("formal/runs.toml")
    tree.write("formal/runs.toml",
               run_count_gate.re.sub(rf"^{field} = .*$", f"{field} = {typed}", kept,
                                     count=1, flags=run_count_gate.re.M))
    assert only(tree.problems(), f"recorded {field}="), tree.problems()


@pytest.mark.parametrize("was, now", (
    ("2 workers", "9 workers"), ("1 cores", "8 cores"), (os.uname().machine, "vax"),
))
def test_kept_summaries_from_two_different_runs(tree, was, now):
    """One disagreement among the rows is a record assembled from two runs, and
    it is reported once rather than once per row. `arch` is in the tuple for the
    reason `queue` is read at all: it was captured and compared to nothing, and a
    JVM does not print the brand string `host` wears, so rows agreeing with each
    other is the only checkable claim left in it."""
    head = f"Mut_BugFooOpens.cfg with 2 workers on 1 cores (Some OS {os.uname().machine})"
    tree.edit("formal/runs.toml", head, head.replace(was, now))
    assert len(only(tree.problems(), "disagree about workers/cores/arch")) == 1


def test_a_green_row_that_reports_no_state_count(tree):
    """`check_record` skips the distinct floor on a non-digit, so a GREEN row
    whose two halves politely agree there is nothing to compare escapes
    `floors.txt` entirely — and the published table loses the numbers to an em
    dash. TLC prints a summary on every run that reaches a verdict."""
    tree.write("formal/runs.toml", tree.record(
        safety=MATRIX_SAFETY.replace("states=4000  distinct=200 depth=6",
                                     "states=?     distinct=?   depth=?"),
        tlc=tlc_kept(tree.when)["safety"].replace(
            "4000 states generated, 200 distinct states found, 0 states left on queue."
            " The depth of the complete state graph search is 6. ", "")))
    assert only(tree.problems(), "came back GREEN and TLC printed no state count")


def test_a_green_row_with_states_left_on_its_queue(tree):
    """`queue` was captured by `TLC_ROW` and compared to nothing, so a record
    could claim an exhaustive GREEN while its own next words said a billion
    states were never explored."""
    tree.edit("formal/runs.toml", "200 distinct states found, 0 states left",
              "200 distinct states found, 999999999 states left")
    assert only(tree.problems(), "states on its queue — an exhaustive run leaves none")


def test_a_red_row_may_leave_states_on_its_queue(tree):
    """The other direction, and the reason the rule is about GREEN: TLC stops
    where it finds the error, so a queue is what a RED row IS. 148 of the 199
    recorded rows carry one."""
    tree.edit("formal/runs.toml", "40 distinct states found, 0 states left",
              "40 distinct states found, 12 states left")
    assert not only(tree.problems(), "states on its queue")


def test_more_distinct_states_than_were_generated(tree):
    """The other field of TLC's own sentence that nothing read. No run finds more
    distinct states than it made, so the pair is checkable without a second
    program — and `states` alone is held only to the matrix's copy of itself."""
    tree.write("formal/runs.toml", tree.record(
        safety=MATRIX_SAFETY.replace("states=4000 ", "states=1    "),
        tlc=tlc_kept(tree.when)["safety"].replace("4000 states generated", "1 states generated")))
    assert only(tree.problems(), "distinct among them — no run finds more")


def test_a_number_where_tlc_printed_nothing(tree):
    """The other direction of the same agreement, which nothing drove: the case
    above has the matrix say `?` where TLC printed a number, and this one has the
    matrix say a number where TLC printed none."""
    tree.write("formal/runs.toml", tree.record(
        tlc=tlc_kept(tree.when)["safety"].replace(
            "4000 states generated, 200 distinct states found, 0 states left on queue."
            " The depth of the complete state graph search is 6. ", "")))
    assert only(tree.problems(), "recorded states=4000 and TLC's own summary says nothing")


def test_report_will_not_publish_from_a_record_that_does_not_check_out(tree, capsys):
    tree.edit("formal/runs.toml", "distinct=200", "distinct=48")
    assert run_count_gate.run(tree.root, ["--report"]) == 1
    assert not capsys.readouterr().out


def test_two_runs_for_one_tier(tree):
    tree.write("formal/runs.toml", tree.read("formal/runs.toml") + "\n[[run]]\ntier = \"safety\"\n")
    assert only(tree.problems(), "one run per tier")


def test_a_tier_the_record_has_never_seen(tree):
    """And it is ONE cause: without this rule the Results groups said the family
    had gone from the tree and the region generator raised `KeyError`, so a
    reader was told the tree is wrong when a run is simply missing."""
    kept = tree.read("formal/runs.toml")
    tree.write("formal/runs.toml", kept[: kept.index('\n[[run]]\ntier = "safety"')]
               + kept[kept.index('\n[[run]]\ntier = "safety"'):kept.index('\n[[run]]\ntier = "liveness"')])
    problems = tree.problems()
    assert problems == only(problems, "has no run of it"), problems
    assert run_count_gate.run(tree.root, ["--report"]) == 1


def test_a_tier_the_runner_does_not_list(tree):
    tree.edit("formal/runs.toml", 'tier = "liveness"', 'tier = "midnight"')
    assert only(tree.problems(), "has a run of midnight and formal/run-tlc.sh lists no tier")
    assert run_count_gate.run(tree.root, ["--report"]) == 1


def test_no_record_at_all(tree):
    (tree.root / "formal/runs.toml").unlink()
    assert only(tree.problems(), "no run has been recorded")


def test_a_record_with_no_runs_in_it(tree):
    tree.write("formal/runs.toml", "# nothing here\n")
    assert only(tree.problems(), "holds no [[run]]")


def test_the_runner_refusing_the_query(tree):
    """`--tiers` is the one thing this gate asks of the runner. If it stops
    answering, every comparison below loops over an empty roster and passes."""
    tree.write("formal/run-tlc.sh", "#!/usr/bin/env bash\nexit 3\n")
    (tree.root / "formal/run-tlc.sh").chmod(0o755)
    assert only(tree.problems(), "--tiers exited 3")


# --- the totals are counted, never stored ----------------------------------


def test_the_wall_clock_is_the_sum_of_the_rows(tree):
    assert "607 s" in tree.report()
    rows = run_count_gate.matrix_rows(MATRIX_SAFETY.replace(" 600s", " 900s"))
    assert run_count_gate.totals(rows)["seconds"] == 907


def test_the_tally_is_counted_out_of_the_verdicts(tree):
    assert "1 GREEN, 1 RED" in tree.report()


def test_the_roster_sentence_is_derived_from_the_tree(tree):
    body = tree.report()
    assert "2 `Bug*` switches" in body and "remaining switches are `BugBarOpens`" in body


def test_unrelated_numbers_in_prose_do_not_change_the_report(tree):
    original = tree.report()
    tree.write("docs/formal.md", "Earlier safety run with 300 configurations in 100 s.\n")
    tree.commit("historical comparison")
    assert tree.report() == original


def test_a_recorded_configuration_in_no_results_group(tree, monkeypatch):
    """The table would silently not show it, under a sentence saying every row
    of it is from one run."""
    monkeypatch.setattr(run_count_gate, "TABLE_GROUPS", GROUPS[1:])
    assert only(tree.problems(), "Shipped.cfg is in no Results group")
    assert run_count_gate.run(tree.root, ["--report"]) == 1


def test_a_results_group_that_matches_nothing(tree, monkeypatch):
    monkeypatch.setattr(
        run_count_gate, "TABLE_GROUPS", GROUPS + (("`Gone_*.cfg` — a family", ("Gone_*.cfg",)),)
    )
    assert only(tree.problems(), "matches no recorded configuration")


def test_the_results_table_counts_come_out_of_the_record(tree):
    body = tree.report()
    assert "| 900 | 44 | 9 | 300 s |" in body, body
    assert "| 4 000 | 200 | 6 | 600 s |" in body, body
    assert "**GREEN**" in body and "`RED: FooStaysClosed`" in body, body


def test_the_comutant_roster_sentence_reads_its_registry(tree):
    assert "accounts for 2." in tree.report()
    tree.edit("formal/comutants.toml", "phase2_count = 2", "phase2_count = 1")
    assert "accounts for 1." in tree.report()


def test_a_partial_run_is_not_a_roster_run(tree, tmp_path):
    log = tmp_path / "partial.log"
    log.write_text(MATRIX_SAFETY.splitlines()[0] + "\n")
    with pytest.raises(RuntimeError, match="covers no tier whole"):
        run_count_gate.record(tree.root, log)


def test_a_log_with_no_rows_in_it(tree, tmp_path):
    log = tmp_path / "empty.log"
    log.write_text("tla-lint: ok\n")
    with pytest.raises(RuntimeError, match="no `<cfg>"):
        run_count_gate.record(tree.root, log)


def test_a_log_carrying_a_row_of_no_tier(tree, tmp_path):
    log = tmp_path / "stray.log"
    log.write_text(
        MATRIX_SAFETY + "\n" + MATRIX_LIVENESS
        + "\nGone.cfg  GREEN  states=1 distinct=1 depth=1 1s\n"
    )
    with pytest.raises(RuntimeError, match="belong to no covered tier"):
        run_count_gate.record(tree.root, log)


def test_a_verdict_carrying_a_tla_operator_survives_the_record(tree, tmp_path):
    """`run-tlc.sh` falls through to TLC's own error line when no invariant name
    is on it, and TLA+ operators are `/\\` and `\\/` — which a TOML basic string
    reads as escapes and refuses to parse."""
    log = tmp_path / "backslash.log"
    log.write_text(
        MATRIX_SAFETY.replace("RED: FooStaysClosed", "RED: Error: x' = a /\\ b")
        + "\n" + MATRIX_LIVENESS + "\n"
    )
    run_count_gate.record(tree.root, log)
    assert "/\\ b" in run_count_gate.load(tree.root)["safety"]["rows"][1]["verdict"]


def test_recording_a_row_whose_log_has_gone(tree, tmp_path):
    """`formal/out/` is gitignored and the next run overwrites it, so the logs
    exist only at `--record` time. A row recorded without one has nothing behind
    it, and the record would carry a number with a single source again."""
    (tree.root / "formal/out/Shipped.log").unlink()
    log = tmp_path / "all.log"
    log.write_text(MATRIX_SAFETY + "\n" + MATRIX_LIVENESS + "\n")
    with pytest.raises(RuntimeError, match="is missing — record a run, do not type one"):
        run_count_gate.record(tree.root, log)


def test_recording_reads_the_workers_off_the_log_not_the_environment(tree, tmp_path, monkeypatch):
    """`WORKERS=9 … --record` over a log whose banner says two published *"at the
    default `WORKERS=9`"* on three pages. The field is about the run."""
    monkeypatch.setenv("WORKERS", "9")
    tree.write("formal/runs.toml", "# nothing here\n")
    log = tmp_path / "all.log"
    log.write_text(MATRIX_SAFETY + "\n" + MATRIX_LIVENESS + "\n")
    run_count_gate.record(tree.root, log)
    assert all(r["workers"] == 2 for r in run_count_gate.load(tree.root).values())


@pytest.fixture
def prepared(tree, tmp_path, monkeypatch):
    """The small two-tier tree with its own immutable copy of the runner inputs."""
    work = tmp_path / "matrix"
    work.mkdir()
    for name in ("gen-configs.sh", "TokenExport.cfg", "tla-lint.py", "traces/input.jsonl"):
        tree.write("formal/" + name, f"fixture: {name}\n")
    for path in (tree.root / "formal").rglob("*"):
        if path.is_file() and path.suffix in (".cfg", ".tla", ".sh", ".py", ".txt", ".jsonl"):
            target = work / path.relative_to(tree.root / "formal")
            target.parent.mkdir(exist_ok=True)
            target.write_bytes(path.read_bytes())
    (work / "tlc_inputs.py").write_bytes(pathlib.Path(run_count_gate.tlc_inputs.__file__).read_bytes())
    monkeypatch.setattr(run_count_gate, "config_dir", lambda formal: work)
    digest = run_count_gate.current_inputs(tree.root)
    marker = f"run-tlc: base={tree.head()} inputs-sha256={digest}\n"
    tree.write("formal/runs.toml", "# no previous run\n")
    log = tmp_path / "all.log"
    log.write_text(marker + MATRIX_SAFETY + "\n" + MATRIX_LIVENESS + "\n")
    for path in (tree.root / "formal/out").glob("*.log"):
        path.write_text(marker + path.read_text())
    return work, log, digest


def test_a_local_run_keeps_its_base_and_input_hash(tree, prepared):
    _, log, digest = prepared
    run_count_gate.record(tree.root, log)
    records = run_count_gate.load(tree.root)
    assert set(records) == {"safety", "liveness"}
    for record in records.values():
        assert record["commit"] == tree.head()
        assert record["inputs_sha256"] == digest
    assert not tree.problems()
    first = tree.read("formal/runs.toml")
    tree.write("docs/formal.md", tree.read("docs/formal.md") + "\nAnother note.\n")
    tree.commit("unrelated note")
    run_count_gate.record(tree.root, log)
    assert tree.read("formal/runs.toml") == first


def test_a_rebased_record_still_requires_the_original_log_stamp(tree, prepared):
    _, log, _ = prepared
    run_count_gate.record(tree.root, log)
    old = tree.head()
    tree.commit("the revision used to locate the inputs after a rebase")
    current = tree.head()
    path = "formal/runs.toml"
    mapped = tree.read(path).replace(
        f'commit = "{old}"', f'commit = "{current}"\ncapture_base = "{old}"'
    )
    tree.write(path, mapped)
    report = tree.report()
    assert old in report and current in report
    run_count_gate.record(tree.root, log)
    assert tree.read(path) == mapped
    log.write_text(log.read_text().replace(old, current))
    with pytest.raises(RuntimeError, match="matching base and inputs hash"):
        run_count_gate.record(tree.root, log)
    tree.write(path, mapped.replace(f'capture_base = "{old}"', 'capture_base = "bogus"'))
    assert len(only(tree.problems(), "capture_base")) == 2
    tree.write(path, mapped.replace(current, "0" * 40))
    assert len(only(tree.problems(), "is not in the history of HEAD")) == 2


@pytest.mark.parametrize("name", [
    "Mini.tla", "Shipped.cfg", "Mut_BugFooOpens.cfg", "TokenExport.cfg",
    "gen-configs.sh", "run-tlc.sh", "floors.txt", "tla-lint.py", "traces/input.jsonl",
    "tlc_inputs.py",
])
def test_a_changed_input_invalidates_the_record(tree, prepared, name):
    work, log, _ = prepared
    run_count_gate.record(tree.root, log)
    path = work / name
    before = path.read_bytes()
    path.write_bytes(before + b"\n")
    assert any("inputs" in f for f in tree.problems())
    assert run_count_gate.run(tree.root, ["--report"]) == 1
    path.write_bytes(before)
    assert not tree.problems()


@pytest.mark.parametrize("damage", ["missing", "base", "digest", "twice", "capture"])
def test_a_mixed_capture_cannot_be_recorded(tree, prepared, damage):
    _, log, digest = prepared
    victim = log if damage == "capture" else tree.root / "formal/out/Shipped.log"
    marker, rest = victim.read_text().split("\n", 1)
    if damage == "missing":
        victim.write_text(rest)
    elif damage == "twice":
        victim.write_text(marker + "\n" + victim.read_text())
    elif damage == "base":
        victim.write_text(victim.read_text().replace(tree.head(), "a" * 40))
    else:
        victim.write_text(victim.read_text().replace(digest, "0" * 64))
    before = tree.read("formal/runs.toml")
    with pytest.raises(RuntimeError, match="matching base and inputs hash"):
        run_count_gate.record(tree.root, log)
    assert tree.read("formal/runs.toml") == before


def test_a_repeated_row_does_not_replace_the_ledger(tree, prepared):
    _, log, _ = prepared
    before = tree.read("formal/runs.toml")
    log.write_text(log.read_text() + MATRIX_LIVENESS + "\n")
    with pytest.raises(RuntimeError, match="duplicate"):
        run_count_gate.record(tree.root, log)
    assert tree.read("formal/runs.toml") == before


def test_a_missing_hash_cannot_revert_to_a_commit_only_comparison(tree, prepared):
    _, log, digest = prepared
    run_count_gate.record(tree.root, log)
    path = "formal/runs.toml"
    tree.write(path, tree.read(path).replace(f'inputs_sha256 = "{digest}"\n', ""))
    assert len(only(tree.problems(), "inputs_sha256")) == 2


def test_recording_one_tier_preserves_the_other(tree, tmp_path):
    log = tmp_path / "liveness.log"
    log.write_text(MATRIX_LIVENESS + "\n")
    safety = run_count_gate.load(tree.root)["safety"]
    run_count_gate.record(tree.root, log)
    assert run_count_gate.load(tree.root)["safety"] == safety
    first = tree.read("formal/runs.toml")
    run_count_gate.record(tree.root, log)
    assert tree.read("formal/runs.toml") == first


def test_recording_the_same_matrix_twice_moves_nothing(tree, tmp_path):
    """It used to stamp `date.today()` and HEAD on every call, so re-recording one
    capture republished it as a later run — of a tree it had never seen. The
    measured form: `commit` re-pointed at whatever had been committed since."""
    log = tmp_path / "all.log"
    log.write_text(MATRIX_SAFETY + "\n" + MATRIX_LIVENESS + "\n")
    run_count_gate.record(tree.root, log)
    first = tree.read("formal/runs.toml")
    tree.write("docs/formal.md", tree.read("docs/formal.md") + "\nsomething else\n")
    tree.commit("a commit after the run")
    run_count_gate.record(tree.root, log)
    assert tree.read("formal/runs.toml") == first


def test_recording_a_new_matrix_against_a_head_younger_than_the_run(tree, tmp_path):
    """A run of a tree that no longer exists is the defect one level up, and it is
    the one provenance field TLC cannot corroborate — so the check is on the only
    thing that is checkable, the order of the two clocks."""
    for name, text in logs(when="2019-01-01 00:00:00").items():
        tree.write(f"formal/out/{name}.log", text)
    tree.write("formal/runs.toml", "# nothing here\n")
    log = tmp_path / "all.log"
    log.write_text(MATRIX_SAFETY + "\n" + MATRIX_LIVENESS + "\n")
    with pytest.raises(RuntimeError, match="record before committing, or re-run the tier"):
        run_count_gate.record(tree.root, log)


def test_a_run_tlc_timed_past_an_hour_records_and_checks_out(tree, tmp_path):
    """Past an hour TLC prints `Finished in 01h 12min` and drops the seconds. Read
    as seconds, a 72-minute Liveness.cfg could not be recorded at all, and a clock
    TLC truncated trails the runner's by up to 59 s more than the JVM bracket."""
    tree.write("formal/out/Liveness.log", tlc_log(900, 44, 9, "01h 12min"))
    bound = 72 * 60 + 59 + run_count_gate.CLOCK_SLACK
    for seconds in (bound, bound + 1):
        log = tmp_path / f"{seconds}.log"
        log.write_text(
            MATRIX_SAFETY + "\n" + MATRIX_LIVENESS.replace(" 300s", f" {seconds}s") + "\n"
        )
        tree.write("formal/runs.toml", "# nothing here\n")
        run_count_gate.record(tree.root, log)
        if seconds == bound:
            assert tree.problems() == []
        else:
            assert only(tree.problems(), "Liveness.cfg recorded"), tree.problems()


def test_record_and_audit_an_overnight_tier(tree, tmp_path):
    start = "2099-12-31 23:55:00"
    for name, text in logs(start).items():
        tree.write(f"formal/out/{name}.log", text)
    tree.write("formal/runs.toml", "# fresh run\n")
    log = tmp_path / "all.log"
    log.write_text(MATRIX_SAFETY + "\n" + MATRIX_LIVENESS + "\n")
    run_count_gate.record(tree.root, log)
    assert run_count_gate.load(tree.root)["safety"]["date"] == "2099-12-31"
    assert tree.problems() == []
    tree.edit("formal/runs.toml", after_shipped(start), "2100-01-02 00:05:00")
    assert only(tree.problems(), "discontinuous")


@pytest.mark.parametrize("later", ["2099-12-31 23:45:00", "2100-01-01 05:05:00",
                                    "2100-02-31 00:05:00"])
def test_record_rejects_mixed_tlc_runs(tree, tmp_path, later):
    start = "2099-12-31 23:55:00"
    for name, text in logs(start).items():
        tree.write(f"formal/out/{name}.log", text.replace(after_shipped(start), later))
    log = tmp_path / "all.log"
    log.write_text(MATRIX_SAFETY + "\n" + MATRIX_LIVENESS + "\n")
    with pytest.raises(RuntimeError, match="discontinuous|invalid TLC start"):
        run_count_gate.record(tree.root, log)


def test_recording_logs_that_disagree_with_each_other(tree, tmp_path):
    """Within one tier, because that is where a run is one run. `liveness` is a
    single row here and a single row cannot disagree with itself — the first
    version of this case put the odd log there and never raised."""
    tree.write("formal/out/Mut_BugFooOpens.log", tlc_log(90, 40, 4, "06s", workers=8))
    log = tmp_path / "all.log"
    log.write_text(MATRIX_SAFETY + "\n" + MATRIX_LIVENESS + "\n")
    with pytest.raises(RuntimeError, match="the logs disagree about workers/cores"):
        run_count_gate.record(tree.root, log)


def test_recording_a_log_from_another_machine(tree, tmp_path):
    """`host` is the log's core count wearing this machine's brand string, so the
    two have to be one box. Folded, not substring-matched: the JVM writes
    `aarch64` where `uname` writes `arm64`, and the plain comparison refused
    every honest record on this machine."""
    for name, text in logs().items():
        tree.write(f"formal/out/{name}.log", text.replace(os.uname().machine, "s390x"))
    log = tmp_path / "all.log"
    log.write_text(MATRIX_SAFETY + "\n" + MATRIX_LIVENESS + "\n")
    with pytest.raises(RuntimeError, match="record where the run happened"):
        run_count_gate.record(tree.root, log)


def test_recording_a_whole_tier_leaves_a_green_tree(tree, tmp_path):
    log = tmp_path / "all.log"
    log.write_text(MATRIX_SAFETY + "\n" + MATRIX_LIVENESS + "\n")
    tree.write("formal/runs.toml", "# nothing here\n")
    assert tree.problems()
    run_count_gate.record(tree.root, log)
    run_count_gate.run(tree.root, ["--report"])
    assert tree.problems() == []


def test_linux_host_metadata_uses_the_local_isa_and_logged_core_count(monkeypatch):
    machine = os.uname_result(("Linux", "fixture", "release", "version", "aarch64"))
    monkeypatch.setattr(run_count_gate.os, "uname", lambda: machine)

    def reject_sysctl(*_args, **_kwargs):
        raise AssertionError("Linux host metadata must not require macOS sysctl")

    monkeypatch.setattr(run_count_gate.subprocess, "run", reject_sysctl)
    assert run_count_gate.host(2) == "aarch64 (2 cores)"


@pytest.mark.parametrize("status, brand, expected", [(0, "Apple fixture\n", "Apple fixture"), (1, "", "arm64")])
def test_darwin_host_metadata_keeps_brand_and_isa_fallback(monkeypatch, status, brand, expected):
    machine = os.uname_result(("Darwin", "fixture", "release", "version", "arm64"))
    monkeypatch.setattr(run_count_gate.os, "uname", lambda: machine)

    def sysctl(command, **kwargs):
        assert command == ["sysctl", "-n", "machdep.cpu.brand_string"]
        assert kwargs == {"capture_output": True, "text": True}
        return subprocess.CompletedProcess(command, status, brand, "")

    monkeypatch.setattr(run_count_gate.subprocess, "run", sysctl)
    assert run_count_gate.host(3) == f"{expected} (3 cores)"


# --- the row itself --------------------------------------------------------


def test_the_book_uses_only_checked_rows(tree, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts/pages"))
    import assurance
    import transport_bridge_gate as bridge

    for source in (bridge.BRIDGE, bridge.REASSEMBLER, bridge.SCOPES):
        tree.write(source, (ROOT / source).read_text())
    matrix = bridge.config_dir(ROOT / "formal")
    tree.write(bridge.CONFIG, (matrix / bridge.CONFIG.name).read_text())
    page = {"path": "formal.md", "sub_items": [], "content": (ROOT / "docs/formal.md").read_text()}
    book = {"items": [{"Chapter": page}]}
    original = page["content"]
    assurance.insert_report(book, tree.root, "formal.md")
    assert bridge.audit(tree.root, publish=True)[1] in page["content"]
    assert tree.report() in page["content"]
    page["content"] = original
    tree.edit("formal/runs.toml", "distinct=200", "distinct=48")
    with pytest.raises(ValueError, match="distinct"):
        assurance.insert_report(book, tree.root, "formal.md")
    assert page["content"] == original
    tree.edit("formal/runs.toml", "distinct=48", "distinct=200")
    assurance.insert_report(book, tree.root, "formal.md")
    assert tree.report() in page["content"]


@pytest.mark.parametrize("markers", [0, 2])
def test_the_book_needs_exactly_one_results_table(tree, monkeypatch, markers):
    monkeypatch.syspath_prepend(str(ROOT / "scripts/pages"))
    import assurance

    page = {"path": "formal.md", "sub_items": [], "content": "<!-- tlc-results -->" * markers}
    with pytest.raises(ValueError, match="exactly one"):
        assurance.insert_report({"items": [{"Chapter": page}]}, tree.root, "formal.md")


def test_check_assurance_sh_runs_this_gate():
    """The row as `check-assurance.sh` runs it, over its CODE — a `#` in front of
    the line is not a row, and that is how eleven guards were switched off at once."""
    assert gate_lines.runs((ROOT / "scripts/check-assurance.sh").read_text(), "scripts/checks/run_count_gate.py")


def test_the_usage_line_refuses_what_it_does_not_take():
    assert run_count_gate.main(["--nonsense"]) == 2
    assert run_count_gate.main(["--record"]) == 2
    assert run_count_gate.main(["--report", "extra"]) == 2
