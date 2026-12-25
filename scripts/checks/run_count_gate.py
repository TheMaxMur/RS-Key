#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""Validate and record TLC tier runs. Render checked results with --report.

Compare the runner's rows with the independent TLC summaries and the current
inputs, tier membership and floors. The recorder needs the raw logs. Later
checks use the summaries kept in runs.toml and cannot authenticate the run.
"""

import datetime
import fnmatch
import os
import pathlib
import re
import subprocess
import sys
import tomllib

import assurance_gate
import tlc_inputs
from config_gen_gate import config_dir, tier_command

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The recorded runs. One `[[run]]` per tier, each holding the runner's own
#: output verbatim; every number this gate publishes is counted back out of it.
RECORD = pathlib.Path("formal/runs.toml")
RUNNER = pathlib.Path("formal/run-tlc.sh")
FLOORS = pathlib.Path("formal/floors.txt")
COMUTANTS = pathlib.Path("formal/comutants.toml")

#: Where the runner leaves TLC's own output, one log per configuration. Gitignored
#: and rewritten by the next run, so `--record` reads them while they exist and
#: keeps what they said; nothing at gate time can go looking.
LOG_DIR = pathlib.Path("formal/out")

#: Configurations of a tier that no recorded run covers. Zero, because a tier
#: whose roster has moved since the last run is one the documentation may not
#: describe as observed. Raising it is allowed and deliberate — the generated
#: sentence then says how many rows nobody watched, which is the honest form of
#: the claim rather than its absence.
UNOBSERVED_FLOOR = 0

# Every recorded configuration belongs to a result group. Empty groups fail too.
TABLE_GROUPS = (
    ("`Shipped.cfg` — the tree as it stands, `SYMMETRY` on, firmware constants",
     ("Shipped.cfg",)),
    ("`AlwaysUv.cfg` — AS-AUTH-2's other arm: the build that ships it",
     ("AlwaysUv.cfg",)),
    ("`PermWide.cfg` — `WidePerms`'s other arm: all sixteen permission subsets",
     ("PermWide.cfg",)),
    ("`PermWideMut_*.cfg` — and what says that arm's observers can fail",
     ("PermWideMut_*.cfg",)),
    ("`ForceChange.cfg` — `ForceChangeModelled`'s other arm: EF_MINPINLEN[1], the"
     " forced-PIN-change gate",
     ("ForceChange.cfg",)),
    ("`Historical_E76.cfg` — the seed-lead taken back out", ("Historical_E76.cfg",)),
    ("`Historical_E77.cfg` — the grant back in phase 2 **and** the consumer fix out",
     ("Historical_E77.cfg",)),
    ("`Mut_*.cfg` — mutant against the whole invariant set", ("Mut_*.cfg",)),
    ("`Solo_*.cfg` — the same mutants against their **own** target only",
     ("Solo_*.cfg",)),
    ("`SoloClause_*.cfg` — and against **one clause** of it", ("SoloClause_*.cfg",)),
    ("`Fairness.cfg` — `ENABLED OpAdvances => ~Idle`, at the liveness constants",
     ("Fairness.cfg",)),
    ("`FairMut_*.cfg` — E160 verbatim", ("FairMut_*.cfg",)),
    ("`Seams.cfg` — the second module: the applet seams", ("Seams.cfg",)),
    ("`SeamMut_*.cfg` / `SeamSolo_*.cfg`", ("SeamMut_*.cfg", "SeamSolo_*.cfg")),
    ("`Store.cfg` — the third module: the flash layer", ("Store.cfg",)),
    ("`StoreMut_*.cfg` / `StoreSolo_*.cfg`", ("StoreMut_*.cfg", "StoreSolo_*.cfg")),
    ("`StoreInduction.cfg` — `IndInv /\\ Next => IndInv'`, the probe that found one",
     ("StoreInduction.cfg",)),
    ("`StoreInductionMut_*.cfg` — what says that probe can go red",
     ("StoreInductionMut_*.cfg",)),
    ("`Lattice.cfg` — the fourth module: the retry/recovery lattice", ("Lattice.cfg",)),
    ("`LatMut_*.cfg` / `LatSolo_*.cfg`", ("LatMut_*.cfg", "LatSolo_*.cfg")),
    ("`LatInduction.cfg` — `IndInv /\\ Next => IndInv'`, the probe that found NOTHING",
     ("LatInduction.cfg",)),
    ("`LatInductionMut_*.cfg` — what says that probe can go red",
     ("LatInductionMut_*.cfg",)),
    ("`Policies.cfg` — all four applets' stateful operation policies",
     ("Policies.cfg",)),
    ("`PolicyMut_*.cfg` / `PolicySolo_*.cfg`", ("PolicyMut_*.cfg", "PolicySolo_*.cfg")),
    ("`Admin.cfg` — the fifth module: the administrative surface", ("Admin.cfg",)),
    ("`AdminMut_*.cfg` / `AdminSolo_*.cfg`", ("AdminMut_*.cfg", "AdminSolo_*.cfg")),
    ("`Display.cfg` — the sixth module: the trusted-display ceremony",
     ("Display.cfg",)),
    ("`DispMut_*.cfg` / `DispSolo_*.cfg`", ("DispMut_*.cfg", "DispSolo_*.cfg")),
    ("`Boot.cfg` / `BootCarry.cfg` — the seventh module, and its open hardware "
     "assumption's other arm", ("Boot.cfg", "BootCarry.cfg")),
    ("`BootMut_*.cfg` / `BootSolo_*.cfg` / `BootCarryMut_*.cfg`",
     ("BootMut_*.cfg", "BootSolo_*.cfg", "BootCarryMut_*.cfg")),
    ("`BootInduction.cfg` — `IndInv /\\ Next => IndInv'` from ANY admitted state",
     ("BootInduction.cfg",)),
    ("`BootInductionMut_*.cfg`", ("BootInductionMut_*.cfg",)),
    # The two arms of the write/re-arm order, which every row above collapses
    # into one step. One line, because the pair is one experiment: the RED arm is
    # the order the tree ships and the GREEN one is the order it does not, and a
    # reader given either alone would take it for a property of the split.
    ("`Historical_Boot*.cfg` — the write/re-arm order the tree ships, and the one"
     " it does not",
     ("Historical_BootWriteThenRearm.cfg", "Historical_BootRearmThenWrite.cfg")),
    ("`Transport.cfg` — the eighth module: the CTAPHID reassembler",
     ("Transport.cfg",)),
    ("`TransMut_*.cfg` / `TransSolo_*.cfg`", ("TransMut_*.cfg", "TransSolo_*.cfg")),
    ("`TraceSeams.cfg` / `TraceSeamsBad.cfg` — phase 4: a recorded session "
     "replayed, and one the model must refuse",
     ("TraceSeams.cfg", "TraceSeamsBad.cfg")),
    ("`TraceSecurity.cfg` — raw C-state --beta--> B and alpha == gamma(B)",
     ("TraceSecurity.cfg",)),
    ("`TraceSecurityBad*.cfg` — the shifts the replay must refuse, one control "
     "among them", ("TraceSecurityBad*.cfg",)),
    ("`TokenGate*.cfg` — tier A's requirement half, its oracle, their "
     "disagreement, and one forbidden edge", ("TokenGate*.cfg",)),
    ("`TokenRefinement*.cfg` — phase 5: native B -> A state refinement",
     ("TokenRefinement*.cfg",)),
    ("`Liveness.cfg` — the three temporal properties, at the heap `floors.txt` "
     "gives it", ("Liveness.cfg",)),
    ("`LiveMut_*.cfg` — one mutant per property", ("LiveMut_*.cfg",)),
)


# --- the record ------------------------------------------------------------

#: One line of `run-tlc.sh` output. The verdict field is everything between the
#: configuration and `states=`: a RED carries the invariant it fell on and a
#: FLOOR carries its arithmetic, and both are the part worth keeping.
ROW = re.compile(
    r"^(?P<cfg>\S+\.cfg)\s+(?P<verdict>\S.*?)\s+states=(?P<states>\S+)"
    r"\s+distinct=(?P<distinct>\S+)\s+depth=(?P<depth>\S+)\s+(?P<seconds>\d+)s(?P<mark>.*)$"
)


#: What TLC says about its own run, in TLC's words. The runner greps the first
#: three out of `formal/out/<cfg>.log` to build the matrix row above; `--record`
#: keeps them, and the gate re-derives the row from them. So the two halves of
#: every published number are a `printf` in a shell script and a sentence a JVM
#: wrote, and moving one by hand contradicts the other.
TLC_SUMMARY = re.compile(
    r"^(\d+) states generated, (\d+) distinct states found, (\d+) states left on queue\.$", re.M
)
TLC_DEPTH = re.compile(r"^The depth of the complete state graph search is (\d+)\.$", re.M)
TLC_FINISHED = re.compile(r"^Finished in (?:\d+h \d+min|(?:\d+min )?\d+s)\b", re.M)
TLC_STARTED = re.compile(r"^Starting\.\.\. \((\d{4}-\d\d-\d\d)[ T]([\d:]+)\)$", re.M)
TLC_BANNER = re.compile(r"^Running .*? with (\d+) workers? on (\d+) cores? .*?\(([^,]+),", re.M)

# A failure in the initial state can leave no counts or depth. Every log must
# still identify the machine, worker count and start time.
TLC_ROW = re.compile(
    r"^(?P<cfg>\S+\.cfg)"
    r"\s+with (?P<workers>\d+) workers? on (?P<cores>\d+) cores? \((?P<arch>[^)]+)\)"
    r"\s+Starting\.\.\. \((?P<date>\d{4}-\d\d-\d\d) (?P<time>[\d:]+)\)"
    r"(?:\s+(?P<states>\d+) states generated, (?P<distinct>\d+) distinct states found,"
    r" (?P<queue>\d+) states left on queue\.)?"
    r"(?:\s+The depth of the complete state graph search is (?P<depth>\d+)\.)?"
    r"\s+Finished in (?:(?P<hours>\d+)h (?P<hminutes>\d+)min"
    r"|(?:(?P<minutes>\d+)min )?(?P<seconds>\d+)s)$"
)

#: Seconds the runner's wall clock may exceed TLC's own `Finished in`. It brackets
#: the JVM, so it is always the larger of the two; the gap is start-up and
#: teardown. Measured 0-2 s over all 199 rows of the recorded run, and set here
#: well above that so a cold page cache does not redden the row — while a clock
#: rewritten to tell a different story about cost (539 s over a run TLC timed at
#: 31min 08s) cannot pass either bound.
CLOCK_SLACK = 30

# Repeated JVM startup costs average much less than a single cold start.
# Allow one cold start per tier in addition to this per-row allowance.
TIER_SLACK = 3


def matrix_rows(text):
    """The rows of one recorded matrix, in the order the runner printed them."""
    return [found.groupdict() for line in text.splitlines() if (found := ROW.match(line.strip()))]


def elapsed(found, prefix=""):
    """`Finished in 31min 08s` as seconds. Past an hour TLC prints `01h 12min` and
    drops the seconds, so there this is the minute the run finished in."""
    return (
        int(found[prefix + "hours"] or 0) * 3600
        + int(found[prefix + "hminutes"] or found[prefix + "minutes"] or 0) * 60
        + int(found[prefix + "seconds"] or 0)
    )


def clock_slack(found):
    """How far the runner's clock may run past TLC's for one row: the JVM bracket,
    and the up to 59 s TLC's own clock no longer shows past an hour."""
    return CLOCK_SLACK + (59 if found["hours"] else 0)


def tlc_line(root, cfg):
    """What `formal/out/<cfg>.log` says about itself, as one kept line — or the
    reason there is nothing to keep. Read at `--record` time and only there: the
    logs are gitignored, which is exactly why what they said has to be stored."""
    log = root / LOG_DIR / (cfg[:-4] + ".log")
    if not log.is_file():
        raise RuntimeError(f"{log.relative_to(root)} is missing — record a run, do not type one")
    text = log.read_text(errors="replace")
    finished = TLC_FINISHED.search(text)
    if not finished:
        raise RuntimeError(f"{log.relative_to(root)}: TLC never said it finished")
    banner, started = TLC_BANNER.search(text), TLC_STARTED.search(text)
    if not banner or not started:
        raise RuntimeError(f"{log.relative_to(root)}: its log carries no TLC banner or start time")
    parts = [
        cfg,
        f"with {banner[1]} workers on {banner[2]} cores ({banner[3]})",
        f"Starting... ({started[1]} {started[2]})",
    ]
    if summary := TLC_SUMMARY.findall(text):
        parts.append("{} states generated, {} distinct states found, {} states left on queue.".format(*summary[-1]))
    if depth := TLC_DEPTH.findall(text):
        parts.append(f"The depth of the complete state graph search is {depth[-1]}.")
    parts.append(finished.group(0).strip())
    return " ".join(parts), text


def tiers(root):
    """tier -> [configuration], from the runner. `--tiers` is a pure query there
    precisely so a gate may ask without a jar, a JVM or a lint pass."""
    done = subprocess.run(
        tier_command(root / "formal"), capture_output=True, text=True, cwd=root / "formal"
    )
    if done.returncode != 0:
        raise RuntimeError(f"{RUNNER} --tiers exited {done.returncode}: {done.stderr.strip()[:200]}")
    listed = {}
    for line in done.stdout.splitlines():
        if ": " in line:
            tier, members = line.split(": ", 1)
            listed[tier.strip()] = members.split()
    if not listed:
        raise RuntimeError(f"{RUNNER} --tiers listed no tier")
    return listed


def floors(root):
    """The `floors.txt` rows in file order — first match wins, as the runner reads them."""
    rows = []
    for line in (root / FLOORS).read_text().splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith(("\\*", "#")):
            rows.append(stripped.split())
    return rows


def expected(rows, cfg):
    """(verdict, minimum distinct) `floors.txt` asks of `cfg`, either possibly None."""
    for row in rows:
        if fnmatch.fnmatchcase(cfg, row[0]):
            floor = row[2] if len(row) > 2 else "-"
            return (row[1] if len(row) > 1 else None), (int(floor) if floor.isdigit() else None)
    return None, None


def load(root):
    """The recorded runs, keyed by tier, each with its matrix parsed."""
    path = root / RECORD
    if not path.is_file():
        raise RuntimeError(f"{RECORD} is missing — no run has been recorded")
    runs = {}
    for entry in tomllib.loads(path.read_text()).get("run", []):
        tier = entry.get("tier")
        if not tier:
            raise RuntimeError(f"{RECORD}: a [[run]] with no tier")
        if tier in runs:
            raise RuntimeError(f"{RECORD}: two [[run]] entries for {tier!r} — one run per tier")
        runs[tier] = dict(entry, rows=matrix_rows(entry.get("matrix", "")))
    if not runs:
        raise RuntimeError(f"{RECORD} holds no [[run]] — nothing to publish")
    return runs


def tier_start(rows, starts):
    """The runner starts each JVM after the preceding configuration finishes."""
    first = previous = None
    for row in rows:
        cfg = row["cfg"]
        try:
            start = datetime.datetime.strptime(starts[cfg], "%Y-%m-%d %H:%M:%S")
        except ValueError as exc:
            raise RuntimeError(f"{cfg}: invalid TLC start {starts[cfg]!r}") from exc
        if previous is not None:
            # Start lines fall inside the JVM brackets measured by the runner.
            spacing = (start - previous).total_seconds()
            if spacing < 0 or abs(spacing - seconds) > CLOCK_SLACK:
                raise RuntimeError(f"{cfg}: discontinuous tier, starts {spacing:g}s after"
                                   f" the preceding configuration began ({seconds}s run)")
        else:
            first = start
        previous, seconds = start, int(row["seconds"])
    return first


def check_tlc(where, run, findings):
    """Cross-check the runner's rows and TLC's own summaries for the same run."""
    kept = {}
    for line in run.get("tlc", "").splitlines():
        if found := TLC_ROW.match(line.strip()):
            if found["cfg"] in kept:
                findings.append(f"{where}: {found['cfg']} has two TLC summaries")
            kept[found["cfg"]] = found
        elif line.strip():
            findings.append(f"{where}: {line.strip()[:60]!r} is not a TLC summary line")
    stamps, starts, gaps, truncated = set(), {}, [], 0
    for row in run["rows"]:
        found = kept.pop(row["cfg"], None)
        if found is None:
            findings.append(
                f"{where}: {row['cfg']} is in the matrix and TLC's own summary of it is"
                " not — re-record the run, the row has nothing to check it against"
            )
            continue
        stamps.add((found["workers"], found["cores"], found["arch"]))
        starts[row["cfg"]] = f"{found['date']} {found['time']}"
        green = row["verdict"].startswith("GREEN")
        # TLC prints a summary on every run that reaches a verdict, so a GREEN
        # row without one is not the run it says it is — and `check_record`'s
        # distinct floor is skipped on `?`, so a row could escape `floors.txt`
        # with both halves politely agreeing that there is nothing to compare.
        if green and found["states"] is None:
            findings.append(
                f"{where}: {row['cfg']} came back GREEN and TLC printed no state count"
                " at all — a run that reaches a verdict prints a summary, and this row"
                f" then escapes the floor {FLOORS} puts under it"
            )
        if found["states"] is not None:
            # Two fields of TLC's own sentence that nothing read. `queue` was
            # captured and never compared, so a record could claim an exhaustive
            # GREEN while its own next word said a billion states were never
            # explored; and no run can find more distinct states than it made.
            if green and int(found["queue"]):
                findings.append(
                    f"{where}: {row['cfg']} came back GREEN and TLC left"
                    f" {found['queue']} states on its queue — an exhaustive run leaves"
                    " none, so the verdict and the sentence under it disagree"
                )
            if int(found["states"]) < int(found["distinct"]):
                findings.append(
                    f"{where}: {row['cfg']} generated {found['states']} states and found"
                    f" {found['distinct']} distinct among them — no run finds more"
                    " distinct states than it generated"
                )
        for field in ("states", "distinct", "depth"):
            # `?` is the runner's spelling of "TLC printed none", and TLC leaves
            # both halves out on a run that died on an initial state. So the two
            # must agree about ABSENCE as well as about a number.
            mine, theirs = row[field], found[field]
            if mine != (theirs if theirs is not None else "?"):
                findings.append(
                    f"{where}: {row['cfg']} recorded {field}={mine} and TLC's own summary"
                    f" says {theirs if theirs is not None else 'nothing'} — one of the two"
                    " was edited by hand"
                )
        gap = int(row["seconds"]) - elapsed(found)
        gaps.append(gap)
        truncated += clock_slack(found) - CLOCK_SLACK
        if not 0 <= gap <= clock_slack(found):
            findings.append(
                f"{where}: {row['cfg']} recorded {row['seconds']}s and TLC timed itself at"
                f" {elapsed(found)}s — the runner's clock brackets the JVM, so the gap"
                f" belongs in 0..{clock_slack(found)}s and this one is {gap}s"
            )
    budget = CLOCK_SLACK + TIER_SLACK * len(gaps) + truncated
    if sum(gaps) > budget:
        findings.append(
            f"{where}: the rows are {sum(gaps)}s longer than TLC timed them, over the"
            f" {budget}s a {len(gaps)}-row tier gets — the per-row bound is on a"
            " quantity the published sentence ADDS UP, and this is a wall clock"
            " rewritten to tell a different story about cost"
        )
    # ONE finding for a provenance field, not one per row: 199 copies of "the
    # date is wrong" is the report defect where a reader is told the tree is
    # wrong when one field of one line is.
    if len(stamps) > 1:
        findings.append(
            f"{where}: the kept summaries disagree about workers/cores/arch"
            f" ({len(stamps)} readings) — a record assembled from two runs"
        )
    elif stamps:
        # `arch` is here for the reason `queue` is read at all: it was captured by
        # `TLC_ROW` and compared to nothing. A JVM does not print the brand string
        # `host` wears, so the only checkable claim left in it is that every row
        # says the same box — which `provenance` asks of the LOGS at `--record`
        # time and nothing asked of the record afterwards.
        (workers, cores, _), = stamps
        if len(starts) == len(run["rows"]):
            try:
                date = tier_start(run["rows"], starts).date().isoformat()
                if run.get("date") != date:
                    findings.append(f"{where}: recorded date={run.get('date')!r} and TLC"
                                    f" started the tier on {date}")
            except RuntimeError as exc:
                findings.append(f"{where}: {exc}")
        # `host` is the log's core count wearing the local machine's brand
        # string, so the banner holds the half of it a JVM knows. Read as a
        # number rather than as `host`'s own spelling of it, which is `1 cores`.
        counted = re.search(r"\((\d+) cores?\)", str(run.get("host", "")))
        for field, mine, theirs, agrees in (
            ("workers", str(run.get("workers", "")), workers,
             str(run.get("workers", "")) == workers),
            ("host", str(run.get("host", "")), f"{cores} core(s)",
             counted is not None and counted.group(1) == cores),
        ):
            if not agrees:
                findings.append(
                    f"{where}: recorded {field}={mine!r} and TLC's own banner says"
                    f" {theirs!r} — one of the two was typed"
                )
    for cfg in sorted(kept):
        findings.append(f"{where}: TLC's summary of {cfg} is kept and the matrix has no such row")


# Legacy records from trees with checked-in configurations have no input digest.
MODEL = (":(glob)formal/*.tla", ":(glob)formal/*.cfg", "formal/floors.txt",
         "formal/run-tlc.sh", "formal/gen-configs.sh")


#: Citation edits in comments leave TLC inputs unchanged. In shell scripts,
#: only whole-line comments can be removed safely here.
COMMENTS = {
    ".tla": (re.compile(r"\(\*.*?\*\)", re.S), re.compile(r"\\\*.*$", re.M)),
    ".cfg": (re.compile(r"\(\*.*?\*\)", re.S), re.compile(r"\\\*.*$", re.M)),
    ".txt": (re.compile(r"\\\*.*$", re.M), re.compile(r"^[ \t]*#.*$", re.M)),
    ".sh": (re.compile(r"^[ \t]*#.*$", re.M),),
}


def uncommented(rel, text):
    """`text` as TLC would read it: no comments, no blank lines."""
    for rule in COMMENTS.get(pathlib.PurePosixPath(rel).suffix, ()):
        text = rule.sub("", text)
    return "\n".join(line.rstrip() for line in text.splitlines() if line.strip())


def checked_out_since(root, commit):
    """What of [`MODEL`] this working tree MEANS that `commit` did not.

    The gate reads model CONTENT for exactly two things -- the `Bug*` switch
    names and `Shipped.cfg`'s `INVARIANTS` -- so an edit that changed the state
    space without moving the roster or `floors.txt` left every published count
    stale and the row green. The record carries the commit; this is the question
    it lets the row ask.
    """
    listed = subprocess.run(
        ["git", "-C", str(root), "diff", "--name-only", commit, "--", *MODEL],
        capture_output=True, text=True,
    )
    if listed.returncode != 0:
        return []
    moved = []
    for rel in sorted(q for q in listed.stdout.split("\n") if q):
        was = subprocess.run(
            ["git", "-C", str(root), "show", f"{commit}:{rel}"], capture_output=True, text=True
        )
        here = root / rel
        if was.returncode != 0 or not here.is_file():
            moved.append(rel)
        elif uncommented(rel, was.stdout) != uncommented(rel, here.read_text()):
            moved.append(rel)
    return moved


def current_inputs(root):
    """The bytes seen by TLC, including generated configurations and trace modules."""
    formal = (root / "formal").resolve()
    work = config_dir(formal)
    if work == formal:
        return None
    for name in ("run-tlc.sh", "gen-configs.sh", "floors.txt", "tla-lint.py", "TokenExport.cfg"):
        if (formal / name).read_bytes() != (work / name).read_bytes():
            raise RuntimeError(f"formal/{name} changed after preparing the TLC inputs")
    if pathlib.Path(tlc_inputs.__file__).read_bytes() != (work / "tlc_inputs.py").read_bytes():
        raise RuntimeError("the TLC inputs helper changed after preparing the workspace")
    for pattern in ("*.tla", "traces/*.jsonl"):
        if {p.name for p in formal.glob(pattern)} != {p.name for p in work.glob(pattern)}:
            raise RuntimeError(f"{pattern} inputs changed after preparing the workspace")
        for path in formal.glob(pattern):
            if path.read_bytes() != (work / path.relative_to(formal)).read_bytes():
                raise RuntimeError(f"{path.name} differs from the prepared TLC inputs")
    return tlc_inputs.fingerprint(work)


def check_record(root, runs, listed, floor_rows, findings):
    """Whether each recorded run is a run of the tier as this tree lists it now."""
    try:
        digest = current_inputs(root)
    except (OSError, RuntimeError, ValueError) as error:
        findings.append(f"cannot identify current TLC inputs: {error}")
        return
    for tier, run in sorted(runs.items()):
        where = f"{RECORD} [{tier}]"
        if digest or "inputs_sha256" in run:
            if not digest or run.get("inputs_sha256") != digest:
                findings.append(f"{where}: inputs_sha256 does not match the current TLC inputs"
                                " — re-run the tier and record it")
        check_tlc(where, run, findings)
        for field in ("command", "date", "commit", "host", "workers", "tlc"):
            if not str(run.get(field, "")).strip():
                findings.append(f"{where}: no {field} — a result with no provenance")
        if "capture_base" in run and (
            not digest or not re.fullmatch(r"[0-9a-f]{40}", str(run["capture_base"]))
        ):
            findings.append(f"{where}: capture_base needs a full commit ID and verified TLC inputs")
        commit = str(run.get("commit", ""))
        if commit and not re.fullmatch(r"[0-9a-f]{40}", commit):
            findings.append(f"{where}: commit {commit!r} is not a full 40-character object name")
        elif commit and (root / ".git").exists():
            # A local object left behind by a rebase may be absent from a fresh clone.
            known = subprocess.run(
                ["git", "-C", str(root), "merge-base", "--is-ancestor", commit, "HEAD"],
                capture_output=True,
            )
            if known.returncode != 0:
                findings.append(f"{where}: commit {commit} is not in the history of HEAD")
            for moved in ([] if digest else checked_out_since(root, commit)):
                findings.append(
                    f"{where}: {moved} has moved since {commit[:12]}, the commit this run"
                    " is recorded against — the roster and the floors can still agree"
                    " while every published count is of a state space that has gone."
                    " Re-run the tier and `--record` it"
                )
        seen = [r["cfg"] for r in run["rows"]]
        for cfg in sorted({c for c in seen if seen.count(c) > 1}):
            findings.append(f"{where}: {cfg} recorded {seen.count(cfg)} times")
        for cfg in sorted(set(seen) - set(listed[tier])):
            findings.append(f"{where}: {cfg} is recorded and the tier no longer lists it")
        missing = sorted(set(listed[tier]) - set(seen))
        if len(missing) > UNOBSERVED_FLOOR:
            findings.append(
                f"{where}: {len(missing)} configuration(s) the tier lists are in no"
                f" recorded run, over the floor of {UNOBSERVED_FLOOR} — re-run"
                f" `./formal/run-tlc.sh {tier}` and `--record` it, or raise the floor"
                f" and let the sentence say so ({', '.join(missing[:4])}"
                f"{', …' if len(missing) > 4 else ''})"
            )
        for row in run["rows"]:
            if row["mark"].strip():
                findings.append(
                    f"{where}: {row['cfg']} carries the runner's own"
                    f" `{row['mark'].strip()}` — a failed row is not a published result"
                )
            want, floor = expected(floor_rows, row["cfg"])
            got = row["verdict"].split(":")[0].strip()
            if want and want != got:
                findings.append(
                    f"{where}: {row['cfg']} recorded {got} and {FLOORS} now requires"
                    f" {want} — the record is of a tree this one is not"
                )
            if floor is not None and row["distinct"].isdigit() and int(row["distinct"]) < floor:
                findings.append(
                    f"{where}: {row['cfg']} recorded {row['distinct']} distinct, under the"
                    f" {floor} {FLOORS} now asks of it"
                )


# --- the measured results --------------------------------------------------


def totals(rows):
    """Counted on every call, never stored: a stored total is the second copy
    this row exists to remove."""
    green = sum(1 for r in rows if r["verdict"].startswith("GREEN"))
    red = sum(1 for r in rows if r["verdict"].startswith("RED"))
    return {
        "rows": len(rows),
        "green": green,
        "red": red,
        "seconds": sum(int(r["seconds"]) for r in rows),
    }


def facts(root, runs, listed):
    """Collect the measured rows and their model and mutation coverage."""
    out = {"tier": {}}
    for tier, run in runs.items():
        out["tier"][tier] = dict(
            totals(run["rows"]),
            date=run.get("date", "?"),
            host=run.get("host", "?"),
            workers=run.get("workers", "?"),
            unobserved=len(set(listed.get(tier, [])) - {r["cfg"] for r in run["rows"]}),
        )
    # In the runner's own tier order, and over EVERY recorded tier rather than a
    # pair named here: a third tier would otherwise vanish from the Results table
    # while `check_record` went on saying its rows were fine.
    order = [t for t in listed if t in runs] + [t for t in runs if t not in listed]
    out["ordered"] = [r for tier in order for r in runs[tier]["rows"]]
    out["row"] = {r["cfg"]: r for r in out["ordered"]}
    switches = set()
    for module in sorted((root / "formal").glob("*.tla")):
        switches |= set(re.findall(r"\bBug[A-Za-z0-9]+", module.read_text()))
    families = set()
    for cfg in config_dir(root / "formal").glob("*.cfg"):
        if found := re.search(r"Bug[A-Za-z0-9]+", cfg.name):
            families.add(found.group(0))
    # What `Shipped.cfg` asserts, less `TypeOK`: a type invariant is a
    # well-formedness check on the state, not one of the security properties the
    # published claim is counting.
    block = re.search(
        r"^INVARIANTS\n((?:[ \t]+\S+\n)+)", (config_dir(root / "formal") / "Shipped.cfg").read_text(), re.M
    )
    named = [n for n in (block.group(1).split() if block else []) if n != "TypeOK"]
    comutants = tomllib.loads((root / COMUTANTS).read_text())
    return dict(
        out,
        invariants=len(named),
        switches=len(switches),
        families=len(families),
        familyless=sorted(switches - families),
        models=len(assurance_gate.OWNER_CFGS),
        phase2=comutants["phase2_count"],
        comutants=len(comutants["comutant"]),
    )


def grouped(rows, findings):
    """(label, [row]) per table group, first match winning as the runner's own
    `floors.txt` reading does. Closed both ways: a configuration in no group and
    a group matching nothing are each a line the table would be wrong without."""
    left, out = list(rows), []
    for label, patterns in TABLE_GROUPS:
        mine = [r for r in left if any(fnmatch.fnmatchcase(r["cfg"], p) for p in patterns)]
        if not mine:
            findings.append(
                f"{RECORD}: the Results group {label.split(' — ')[0]} matches no recorded"
                " configuration — a table line about a family that has gone"
            )
        left = [r for r in left if r not in mine]
        out.append((label, mine))
    for row in left:
        findings.append(
            f"{RECORD}: {row['cfg']} is in no Results group — the table would not show"
            " it, and the sentence under it says every row is from one run"
        )
    return out


def spaced(value):
    """`986 836 197`, the way this page has always written a state count."""
    return f"{int(value):,}".replace(",", " ")


def span(values, unit="", group=True):
    """A cell. `—` when TLC reported no such field on some row: the runner writes
    `?` there, and `int('?')` would take the whole table down over one blank.

    `group` because this page has always written a state count with its digits
    grouped and a wall clock without — `2034 s`, never `2 034 s`.
    """
    numbers = [int(v) for v in values if str(v).isdigit()]
    if len(numbers) != len(values) or not numbers:
        return "—"
    lo, hi = min(numbers), max(numbers)
    show = spaced if group else str
    return show(lo) + unit if lo == hi else f"{show(lo)}{unit} – {show(hi)}{unit}"


def verdict_cell(rows):
    """What the group came back as. A single row keeps the invariant it fell on,
    because that — not the colour — is the result."""
    if len(rows) == 1:
        got = rows[0]["verdict"]
        return f"**{got}**" if got.startswith("GREEN") else f"`{got}`"
    heads = sorted({r["verdict"].split(":")[0].strip() for r in rows})
    if len(heads) == 1:
        return f"all {len(rows)} **{heads[0]}**" if heads[0] == "GREEN" else f"all {len(rows)} {heads[0]}"
    return ", ".join(
        f"{sum(1 for r in rows if r['verdict'].startswith(h))} {h}" for h in heads
    )


def results_table(rows, findings):
    """The Results table: the grouping is a judgement, every number is counted."""
    out = [
        "| Configuration | Verdict | States generated | Distinct | Depth | Wall |",
        "|---|---|---|---|---|---|",
    ]
    for label, mine in grouped(rows, findings):
        if not mine:
            continue
        count = "" if len(mine) == 1 else f"{len(mine)} × "
        out.append(
            f"| {count}{label} | {verdict_cell(mine)}"
            f" | {span([r['states'] for r in mine])}"
            f" | {span([r['distinct'] for r in mine])}"
            f" | {span([r['depth'] for r in mine])}"
            f" | {span([r['seconds'] for r in mine], ' s', group=False)} |"
        )
    return "\n".join(out)


def report(f, runs, table):
    """Show each tier's own date, host and base, even when the runs were separate."""
    lines = [
        "| Tier | Configurations | Verdicts | Wall time | Date | Host | Workers |",
        "|---|---:|---|---:|---|---|---:|",
    ]
    for tier, t in sorted(f["tier"].items()):
        lines.append(
            f"| `{tier}` | {t['rows']} | {t['green']} GREEN, {t['red']} RED |"
            f" {t['seconds']} s | {t['date']} | {t['host']} | {t['workers']} |"
        )
    lines.append("")
    for tier, run in sorted(runs.items()):
        source = f"- `{tier}` ran from `{run.get('capture_base', run['commit'])}`"
        if "capture_base" in run:
            source += f" (now `{run['commit']}` after rebase)"
        if digest := run.get("inputs_sha256"):
            source += f" with input SHA-256 `{digest}`"
        lines.append(source + ".")
        if missing := f["tier"][tier]["unobserved"]:
            lines.append(f"  **{missing} configurations were unobserved.**")
    absent = ", ".join(f"`{name}`" for name in f["familyless"]) or "none"
    lines.extend([
        "",
        f"The {f['models']} baseline models define {f['switches']} `Bug*` switches."
        f" {f['families']} have a configuration family. The remaining switches are {absent}.",
        f"The co-refutation registry has {f['comutants']} entries."
        f" The original baseline accounts for {f['phase2']}.",
        "",
        f"`Shipped.cfg` checks {f['invariants']} named invariants at firmware PIN retry limits."
        " RED marks an expected counterexample. The table groups related runs and shows"
        " ranges for their state counts, depths and times.",
        "",
        table,
    ])
    return "\n".join(lines)


def tier_mismatches(runs, listed):
    return [
        f"{RUNNER} lists {tier} and {RECORD} has no run of it — record one with"
        f" `./formal/run-tlc.sh {tier} | tee <log>` and"
        " `python scripts/checks/run_count_gate.py --record <log>`"
        for tier in sorted(set(listed) - set(runs))
    ] + [
        f"{RECORD} has a run of {tier} and {RUNNER} lists no tier by that name"
        for tier in sorted(set(runs) - set(listed))
    ]


def audit(root, *, publish=False):
    """Gate and report share the same validation, including coverage of the table."""
    root = pathlib.Path(root)
    findings = []
    try:
        runs, listed = load(root), tiers(root)
        if unmatched := tier_mismatches(runs, listed):
            return unmatched, "run-count-gate: the record and the tiers disagree"
        check_record(root, runs, listed, floors(root), findings)
        if not findings:
            data = facts(root, runs, listed)
            table = results_table(data["ordered"], findings)
            if publish and not findings:
                return [], report(data, runs, table)
    except (OSError, RuntimeError, ValueError, KeyError) as error:
        findings.append(str(error))
    if findings:
        return findings, "run-count-gate: nothing published"
    return [], (
        f"run-count-gate: ok — {len(runs)} recorded tier run(s),"
        f" {sum(len(r['rows']) for r in runs.values())} of"
        f" {sum(len(v) for v in listed.values())} configuration(s) observed"
    )


# --- the recorder ----------------------------------------------------------


def host(cores):
    """The machine, asked rather than typed — a hand-written host is the same
    defect as a hand-written count, about a fact nobody can check later.

    `cores` comes from TLC's banner rather than from `os.cpu_count()`, because
    the recorder need not be the machine that ran. The brand string is the one
    fact of the three the JVM does not print, so it stays local and the arch is
    held against the banner to say the two are the same box.
    """
    machine = os.uname()
    name = ""
    if machine.sysname == "Darwin":
        brand = subprocess.run(
            ["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True
        )
        name = brand.stdout.strip() if brand.returncode == 0 else ""
    return f"{name or machine.machine} ({cores} cores)"


#: The one ISA under two names each. Folded rather than substring-matched: the
#: banner's `aarch64` does not contain `uname`'s `arm64`, so the plain comparison
#: refused every honest record on this machine.
ARCH = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x86_64", "amd64": "x86_64"}


def arch(text):
    """Whichever ISA name [`ARCH`] knows appears in `text`, folded."""
    return next((v for k, v in ARCH.items() if k in text), text)


def provenance(logs, rows):
    """(date, workers, cores, earliest start) as TLC reported them, over one
    tier's logs.

    Read out of the run and not off the recorder: `WORKERS=9 … --record` over a
    log whose banner says two published *"at the default `WORKERS=9`"* on three
    pages, and `date.today()` is the day somebody got round to recording. One
    disagreement among the logs is a record assembled from two runs.
    """
    seen, starts = {}, {}
    for cfg, text in sorted(logs.items()):
        banner, started = TLC_BANNER.search(text), TLC_STARTED.search(text)
        if not banner or not started:
            raise RuntimeError(f"{cfg}: its log carries no TLC banner or start time")
        # `uname` and the JVM spell one ISA two ways — `arm64` here, `aarch64` in
        # the banner — so the names are folded before they are compared. Compared
        # at all because `host` is the log's core count wearing the local machine's
        # brand string, and those are one box or the field is a fiction.
        if arch(banner.group(3)) != arch(os.uname().machine):
            raise RuntimeError(
                f"{cfg}: TLC ran on {banner.group(3)!r} and this is"
                f" {os.uname().machine} — record where the run happened"
            )
        starts[cfg] = f"{started[1]} {started[2]}"
        seen.setdefault((int(banner[1]), int(banner[2]), banner[3]), []).append(cfg)
    if len(seen) != 1:
        spread = "; ".join(f"{k} ({len(v)} row(s), e.g. {v[0]})" for k, v in sorted(seen.items()))
        raise RuntimeError(f"the logs disagree about workers/cores/arch — {spread}")
    workers, cores, _ = next(iter(seen))
    first = tier_start(rows, starts)
    return first.date().isoformat(), workers, cores, str(first)


def quoted(value):
    """A TOML scalar. Basic strings, because a verdict can carry anything TLC put
    on its error line — including the quotes a literal string could not hold."""
    if isinstance(value, int):
        return str(value)
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def record(root, log):
    """Fold a `run-tlc.sh` capture into [`RECORD`], one `[[run]]` per whole tier."""
    root = pathlib.Path(root)
    capture = pathlib.Path(log).read_text(errors="replace")
    rows = matrix_rows(capture)
    if not rows:
        raise RuntimeError(f"{log}: no `<cfg> <verdict> states=… distinct=… depth=… Ns` row")
    listed = tiers(root)
    seen = {r["cfg"] for r in rows}
    covered = [tier for tier, members in listed.items() if set(members) <= seen]
    if len(seen) != len(rows):
        raise RuntimeError(f"{log}: duplicate configuration in the capture")
    if not covered:
        raise RuntimeError(
            f"{log} covers no tier whole: it holds {len(seen)} configuration(s) and the"
            f" smallest tier needs {min(len(v) for v in listed.values())}."
            " A partial run is not a roster run"
        )
    stray = seen - {cfg for tier in covered for cfg in listed[tier]}
    if stray:
        raise RuntimeError(f"{log}: {len(stray)} row(s) belong to no covered tier: {sorted(stray)[:4]}")

    kept = {}
    if (root / RECORD).is_file():
        for entry in tomllib.loads((root / RECORD).read_text()).get("run", []):
            kept[entry["tier"]] = entry
    head = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True
    )
    digest = current_inputs(root)
    if digest and (head.returncode or not re.fullmatch(r"[a-f0-9]{40}", head.stdout.strip())):
        raise RuntimeError("recording a generated matrix requires a base commit")
    for tier in covered:
        members = set(listed[tier])
        mine = [r for r in rows if r["cfg"] in members]
        matrix = "\n".join(
            f"{r['cfg']:<44} {r['verdict']:<40} states={r['states']:<10}"
            f" distinct={r['distinct']:<9} depth={r['depth']:<3} {r['seconds']}s{r['mark']}"
            for r in mine
        )
        summaries, logs = [], {}
        for r in mine:
            line, text = tlc_line(root, r["cfg"])
            summaries.append(line)
            logs[r["cfg"]] = text
        date, workers, cores, started = provenance(logs, mine)
        # RE-RECORDING THE SAME RUN MOVES NOTHING. `--record` used to stamp
        # `date.today()` and HEAD on every call, so running it twice over one
        # capture republished the run as a different, later one — of a tree it had
        # never seen. An unchanged matrix is the same run; only what its logs said
        # gets attached, and the provenance already recorded stands.
        same = kept.get(tier, {}) if kept.get(tier, {}).get("matrix", "").strip() == matrix else {}
        if digest:
            base = same.get("capture_base", same.get("commit", head.stdout.strip()))
            marker = f"run-tlc: base={base} inputs-sha256={digest}"
            for source, output in [(log, capture), *logs.items()]:
                stamps = [line for line in output.splitlines() if line.startswith("run-tlc: base=")]
                if stamps != [marker]:
                    raise RuntimeError(f"{source}: expected exactly one matching base and inputs hash"
                                       f" ({marker})")
        if same and digest and same.get("inputs_sha256") != digest:
            raise RuntimeError(f"{tier}: refusing to relabel an existing matrix with different inputs")
        if same and (same.get("date"), same.get("workers")) != (date, workers):
            raise RuntimeError(
                f"{tier} is recorded as {same.get('date')} at WORKERS={same.get('workers')}"
                f" and these logs are {date} at {workers} — the matrix is the same run's"
                " and the logs beside it are not"
            )
        if not same:
            # Refuse a base revision younger than the recorded launch.
            when = subprocess.run(
                ["git", "-C", str(root), "log", "-1", "--format=%cd",
                 "--date=format:%Y-%m-%d %H:%M:%S", head.stdout.strip()],
                capture_output=True, text=True,
            ).stdout.strip()
            if when > started:
                raise RuntimeError(
                    f"HEAD was committed {when} and {tier} started {started} — record"
                    " before committing, or re-run the tier: a run of a tree that no"
                    " longer exists is the same defect one level up"
                )
        kept[tier] = {
            "tier": tier,
            "command": f"./formal/run-tlc.sh {tier}",
            "date": same.get("date", date),
            "commit": same.get("commit", head.stdout.strip()),
            **({"capture_base": same["capture_base"]} if "capture_base" in same else {}),
            **({"inputs_sha256": digest} if digest else {}),
            "host": same.get("host", host(cores)),
            "workers": same.get("workers", workers),
            "matrix": matrix + "\n",
            "tlc": "\n".join(summaries) + "\n",
        }
    body = HEADER
    for _, entry in sorted(kept.items()):
        body += "\n[[run]]\n"
        for key, value in entry.items():
            if key in ("matrix", "tlc"):
                # A LITERAL multi-line string: TLC's generic error line reaches
                # this file verbatim and TLA+ operators are `/\` and `\/`, which
                # a basic string reads as escapes and refuses to parse.
                if "'''" in value:
                    raise RuntimeError(f"a {key} row carries ''', which no TOML string holds")
                body += f"{key} = '''\n{value}'''\n"
            else:
                body += f"{key} = {quoted(value)}\n"
    (root / RECORD).write_text(body)
    print(f"run-count-gate: recorded {', '.join(sorted(covered))} into {RECORD}")
    return 0


#: What the record says about itself. Prose only: every number under it is a row
#: of a matrix a run printed.
HEADER = """\
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
#
# Record a complete tier with scripts/checks/run_count_gate.py --record <log>.
# The matrix holds the runner rows. The tlc block keeps independent summaries
# from formal/out while the raw logs are available.
#
# commit locates the base in this history. After a rebase, capture_base retains
# the original log stamp. inputs_sha256 covers prepared inputs including edits.
# Recheck both tiers with scripts/checks/run_count_gate.py --report.
"""


def run(root, argv):
    if argv[:1] == ["--record"]:
        return record(root, argv[1])
    findings, summary = audit(root, publish=True) if argv else audit(root)
    if findings:
        print(f"run-count-gate: {len(findings)} finding(s)", file=sys.stderr)
        for finding in findings:
            print(f"  {finding}", file=sys.stderr)
        return 1
    print(summary)
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    usage = "usage: run_count_gate.py [--report | --record <log>]"
    if argv and argv[0] not in ("--report", "--record"):
        print(usage, file=sys.stderr)
        return 2
    if argv[:1] == ["--record"] and len(argv) != 2 or argv[:1] == ["--report"] and len(argv) != 1:
        print(usage, file=sys.stderr)
        return 2
    return run(ROOT, argv)


if __name__ == "__main__":
    raise SystemExit(main())
