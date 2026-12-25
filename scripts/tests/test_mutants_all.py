# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
"""The mutation table for `scripts/mutants/mutants-all.sh`: its accepted-survivors
baseline and its `--in-diff` mode.

Every case runs the REAL script over a fixture tree with a fake `cargo-mutants`
first on PATH, which prints a fixture roster for `--list` and, for a run, writes
fixture outcome files and the summary line the real tool prints. The script's
own verdict is what is read: its exit code, taken from the process, and the line
that says why — a sweep in CI is a few hours per shard, so a baseline rule that
cannot go red is found out only by the week it should have.

Each rule, the arm that falls when it is deleted, and in which direction:

* a survivor the file does not hold — `..._a_new_survivor_fails_the_shard`,
  "should have been refused"; duplicates are COUNTED, so one accepted copy of a
  mutation that survives twice is `..._counted_not_set_compared`;
* an accepted entry this shard now catches — `..._now_caught_is_stale`;
* an accepted entry the roster no longer produces, asked of shard 1 only —
  `..._no_longer_a_mutant_is_stale`, and its twin that says shard 2 stays quiet;
* an entry outside a `[class] reason` line — `..._an_entry_needs_a_class`;
* `:LINE:COL` is dropped before comparing — the control itself, whose survivors
  sit at other lines than the file's entries;
* whole-file shards cover the roster exactly once and keep repeated names
  together — `..._keep_every_file_and_its_repeated_baseline_names_together`;
* `--in-diff` reads the working tree AND the files git has never seen, exits 2
  on a survivor and 0 on none, and a list that failed is not "none" — the
  `in_diff` cases.
* `--check-baseline` rejects a new missing occurrence, even if a copy remains,
  and allows inherited drift or a baseline update that removes it.
* `--required` rejects unaccepted or ambiguous survivors and keeps timeouts red.
* singular and plural summaries reach both script rows; missing and zero-test
  summaries still fail — the `singular_summary` and summary-refusal cases.
"""

import os
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "mutants/mutants-all.sh"

#: The stand-in. It records what it was asked, answers `--list` from a fixture
#: roster (`diff-list` under `--in-diff`), and for a run copies the fixture
#: outcomes into `--output` and prints the fixture summary, with the real
#: tool's exit codes for survivors and timeouts.
FAKE = """#!/usr/bin/env bash
for cfbk_profile_var in CARGO_PROFILE_TEST_OPT_LEVEL CARGO_PROFILE_TEST_DEBUG CARGO_PROFILE_TEST_DEBUG_ASSERTIONS CARGO_PROFILE_TEST_OVERFLOW_CHECKS; do
  printenv "$cfbk_profile_var" || echo unset
done > "$FAKE/build-profile"
printf '%s\\n' "$@" > "$FAKE/argv"
out="" list=0 diff=""
while [ $# -gt 0 ]; do
  case "$1" in
    --list) list=1 ;;
    --in-diff) diff=$2; cp "$2" "$FAKE/seen-diff"; shift ;;
    --output) out=$2; shift ;;
  esac
  shift
done
if [ "$list" = 1 ]; then
  cp "$FAKE/argv" "$FAKE/list-argv"
  [ -e "$FAKE/list-fails" ] && { echo "error: could not parse the diff" >&2; exit 1; }
  if [ -n "$diff" ]; then
    cat "$FAKE/diff-list"
  elif [[ "$PWD" == */base && -e "$FAKE/base-list" ]]; then
    cat "$FAKE/base-list"
  else
    cat "$FAKE/list"
  fi
  exit 0
fi
mkdir -p "$out/mutants.out"
if [ -e "$FAKE/doc-only-mutant" ]; then
  for kind in missed caught timeout unviable; do : > "$out/mutants.out/$kind.txt"; done
  if cargo-nextest nextest run ${BUILD_ONLY:+--no-run} --verbose --package=${TEST_PACKAGE:-cfbk-a} ${OTHER_PACKAGE:+--package=$OTHER_PACKAGE} --target=x86_64-unknown-linux-gnu; then
    kind=missed
  else
    kind=caught
  fi
  cp "$FAKE/doc-only-mutant" "$out/mutants.out/$kind.txt"
  echo "1 mutant tested in 1s: 1 $kind"
  exit 2
fi
cp "$FAKE"/out/*.txt "$out/mutants.out/"
cat "$FAKE/summary" 2>/dev/null
[ ! -e "$FAKE/run-fails" ] || exit 70
[ ! -s "$out/mutants.out/timeout.txt" ] || exit 3
[ ! -s "$out/mutants.out/missed.txt" ] || exit 2
"""

#: The fixture crate's one source file, and the mutants the fake reports in it,
#: each as `path:LINE:COL: mutation` the way cargo-mutants prints them.
LIB = "crates/cfbk-a/src/lib.rs"
F = f"{LIB}:10:5: replace f -> bool with true"
G1 = f"{LIB}:12:9: replace + with - in g"
G2 = f"{LIB}:12:14: replace + with - in g"
H = f"{LIB}:20:5: replace h -> u8 with 0"
#: A mutant of the roster that this shard never runs: another shard's.
ELSEWHERE = f"{LIB}:30:5: replace k -> u8 with 1"


def name(mutant):
    """The name the baseline holds: the mutant less its `:LINE:COL`."""
    path, line, col, rest = mutant.split(":", 3)
    return f"{path}:{rest}"


ACCEPTED = f"""\
# SPDX-License-Identifier: AGPL-3.0-only
# A comment, and a blank line, which are neither class nor entry.

[masked] a guard a deeper guard repeats
{name(F)}
{name(G1)}
[unpinned] a value no test pins on purpose
{name(ELSEWHERE)}
"""


class Tree:
    """A checkout the script can run in: itself, a crate, a baseline, a git."""

    def __init__(self, root):
        self.root = root / "tree"
        self.fake = root / "fake"
        (self.root / "scripts/mutants").mkdir(parents=True)
        (self.root / "crates/cfbk-a/src").mkdir(parents=True)
        (self.fake / "out").mkdir(parents=True)
        (self.fake / "bin").mkdir()
        shutil.copy(SCRIPT, self.root / "scripts/mutants" / SCRIPT.name)
        shutil.copy(ROOT / "scripts/mutants/mutants-nextest.sh", self.root / "scripts/mutants/mutants-nextest.sh")
        # Control-flow tests use synthetic Linux limits; real enforcement is tested in Linux.
        cgroup = self.fake / "cgroup"
        cgroup.mkdir()
        (cgroup / "memory.max").write_text("4294967296\n")
        (cgroup / "memory.swap.max").write_text("0\n")
        adapter = self.root / "scripts/mutants/mutants-nextest.sh"
        adapter.write_text(adapter.read_text().replace("/sys/fs/cgroup", str(cgroup)).replace(
            "set -euo pipefail\n", "set -euo pipefail\nulimit() { :; }\n", 1
        ))
        uname = self.fake / "bin/uname"
        uname.write_text("#!/usr/bin/env bash\necho Linux\n")
        uname.chmod(0o755)
        (self.root / "scripts/mutants/mutants-accepted.txt").write_text(ACCEPTED)
        (self.root / LIB).write_text("pub fn f() -> bool { false }\n")
        tool = self.fake / "bin" / "cargo-mutants"
        tool.write_text(FAKE)
        tool.chmod(0o755)
        nextest = self.fake / "bin" / "cargo-nextest"
        nextest.write_text("#!/usr/bin/env bash\nexit 0\n")
        nextest.chmod(0o755)
        # The roster floor is 10000, so the fixture roster clears it with filler.
        filler = [f"crates/cfbk-a/src/fill.rs:{i}:1: replace fill{i} -> bool with true"
                  for i in range(10000)]
        self.roster([F, G1, G2, H, ELSEWHERE] + filler)
        (self.fake / "diff-list").write_text("")
        # The control: F and one copy of g survive, at lines the file never
        # names; the other copy of g and H are caught.
        self.outcomes(missed=[F.replace(":10:5:", ":11:5:"), G1], caught=[G2, H])
        self.summary("4 mutants tested in 1s: 2 missed, 2 caught")
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "the tree")

    def roster(self, lines):
        (self.fake / "list").write_text("".join(f"{line}\n" for line in lines))

    def outcomes(self, missed=(), caught=(), timeout=(), unviable=()):
        for kind, lines in (("missed", missed), ("caught", caught),
                            ("timeout", timeout), ("unviable", unviable)):
            (self.fake / "out" / f"{kind}.txt").write_text("".join(f"{m}\n" for m in lines))

    def summary(self, line):
        (self.fake / "summary").write_text(f"{line}\n")

    def accept(self, text):
        (self.root / "scripts/mutants/mutants-accepted.txt").write_text(text)

    def env(self, **extra):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(PATH=f"{self.fake / 'bin'}:{env['PATH']}", FAKE=str(self.fake),
                   HOST_TARGET="x86_64-unknown-linux-gnu", GITHUB_STEP_SUMMARY="/dev/null")
        env.update(extra)
        return env

    def git(self, *args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t",
                        "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
                        "-C", str(self.root), *args],
                       check=True, capture_output=True, env=self.env())

    def run(self, *args, **env):
        """(exit code, output), the code taken from the process."""
        done = subprocess.run(["bash", f"scripts/mutants/{SCRIPT.name}", *args], cwd=self.root,
                              capture_output=True, text=True, env=self.env(**env))
        return done.returncode, done.stdout + done.stderr


@pytest.fixture
def tree(tmp_path):
    return Tree(tmp_path)


# --- the sweep and its baseline -------------------------------------------------


def test_the_control_passes(tree):
    """Every survivor accepted at another line than the file names it, and an
    accepted mutant of another shard's slice: green, and it says why."""
    code, out = tree.run()
    assert code == 0, out
    assert "every survivor of shard 1/1 is accepted" in out


@pytest.mark.parametrize("in_diff", [False, True])
def test_one_caught_mutant_has_a_singular_summary_through_both_rows(tree, in_diff):
    tree.accept("# no accepted survivors\n")
    tree.outcomes(caught=[H])
    tree.summary("1 mutant tested in 1s: 1 caught")
    (tree.fake / "diff-list").write_text(f"{H}\n")
    code, out = tree.run(*(("--in-diff", "HEAD") if in_diff else ()))
    assert code == 0, out
    assert "1 mutant tested in 1s: 1 caught" in out


@pytest.mark.parametrize("in_diff", [False, True])
def test_generated_font_data_uses_the_generator_oracle_in_both_selections(tree, in_diff):
    args = ()
    if in_diff:
        (tree.fake / "diff-list").write_text(f"{F}\n")
        tree.outcomes(caught=[F])
        tree.summary("1 mutant tested in 1s: 1 caught")
        args = ("--in-diff", "HEAD")
    code, out = tree.run(*args)
    assert code == 0, out
    for file in ("argv", "list-argv"):
        argv = (tree.fake / file).read_text().splitlines()
        exclusions = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-e"]
        assert exclusions == ["**/kani.rs", "**/*_kani.rs", "**/third_party/ibm-plex/font_data.rs"]


def test_an_unbounded_native_host_is_refused_through_the_shard_row(tree):
    uname = tree.fake / "bin/uname"
    uname.write_text("#!/usr/bin/env bash\necho Darwin\n")
    uname.chmod(0o755)
    code, out = tree.run()
    assert code == 1, "the shard row should refuse an unbounded native host"
    assert "mutations require a Linux cgroup" in out
    assert not (tree.fake / "argv").exists()


def test_the_shard_row_cannot_increase_mutation_concurrency(tree):
    code, out = tree.run(MUTANTS_JOBS="8")
    assert code == 0, out
    argv = (tree.fake / "argv").read_text().splitlines()
    assert argv[argv.index("-j") + 1] == "1"


def test_mutation_builds_optimize_speed_and_keep_runtime_checks(tree):
    code, out = tree.run(CARGO_PROFILE_TEST_OPT_LEVEL="0", CARGO_PROFILE_TEST_DEBUG="2",
                         CARGO_PROFILE_TEST_DEBUG_ASSERTIONS="false",
                         CARGO_PROFILE_TEST_OVERFLOW_CHECKS="false")
    assert code == 0, out
    assert (tree.fake / "build-profile").read_text().splitlines() == ["3", "0", "true", "true"]


def test_broad_shards_keep_every_file_and_its_repeated_baseline_names_together(tree):
    filler = [f"crates/cfbk-a/src/fill{i % 4}.rs:{i}:1: replace fill{i} -> bool with true"
              for i in range(10000)]
    roster = [F, G1, G2, H, ELSEWHERE] + filler
    tree.roster(roster)
    owners = {}
    for shard in range(1, 5):
        code, out = tree.run(MUTANTS_SHARD=f"{shard}/4")
        assert code == 0, out
        argv = (tree.fake / "argv").read_text().splitlines()
        assert "--shard" not in argv and "--sharding" not in argv
        selected = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-f"]
        assert selected
        for path in selected:
            assert path not in owners, "one file's baseline counts must not span shards"
            owners[path] = shard
        listed = (tree.fake / "list-argv").read_text().splitlines()
        assert "--shard" not in listed and "-f" not in listed
    assert set(owners) == {line.split(":", 1)[0] for line in roster}


def test_a_broad_shard_without_an_assigned_file_is_an_apparatus_failure(tree):
    code, out = tree.run(MUTANTS_SHARD="64/64")
    assert code == 1, out
    assert "has no source files" in out


@pytest.mark.parametrize("memory,swap", [("max", "0"), ("4294967297", "0"),
                                        ("4294967296", "1"), ("0", "0"),
                                        ("18446744073709551615", "0")])
def test_invalid_memory_limits_are_refused_through_the_shard_row(tree, memory, swap):
    (tree.fake / "cgroup/memory.max").write_text(f"{memory}\n")
    (tree.fake / "cgroup/memory.swap.max").write_text(f"{swap}\n")
    code, out = tree.run()
    assert code == 1, "the shard row should refuse an unsafe memory limit"
    assert "FAIL: mutation" in out
    assert not (tree.fake / "argv").exists()


def test_the_container_launcher_enforces_the_whole_tree_limit(tree):
    script = tree.root / "scripts/mutants/mutants-container.sh"
    shutil.copy(ROOT / "scripts/mutants/mutants-container.sh", script)
    docker = tree.fake / "bin/docker"
    docker.write_text("#!/usr/bin/env bash\n"
                      "if [ \"$1\" = image ]; then printf 'nixos/nix@sha256:%064d\\n' 0; exit 0; fi\n"
                      "if [ \"$1\" = cp ]; then mkdir -p \"$3/mutants.out\"; exit 0; fi\n"
                      "if [ \"$1\" != create ]; then exit 0; fi\n"
                      "printf '%s\\n' \"$@\" > \"$FAKE/docker-argv\"\n"
                      "while [ $# -gt 0 ]; do\n"
                      "  if [ \"$1\" = --cidfile ]; then printf '%064d\\n' 1 > \"$2\"; fi\n"
                      "  shift\n"
                      "done\n")
    docker.chmod(0o755)
    done = subprocess.run(["bash", str(script)], cwd=tree.root, capture_output=True,
                          text=True, env=tree.env())
    assert done.returncode == 0, done.stderr
    argv = (tree.fake / "docker-argv").read_text().splitlines()
    for flag in ["--memory=4g", "--memory-swap=4g", "--cpus=2", "--pids-limit=256",
                 "--cap-drop=ALL", "--cap-add=CHOWN", "--cap-add=DAC_OVERRIDE",
                 "--security-opt=no-new-privileges", "--init"]:
        assert flag in argv, f"the actual launcher must enforce {flag}"
    assert argv[argv.index("--name") + 1] == "cfbk-mutants-safe"
    assert not any("dst=/work" in arg for arg in argv)
    command = [line.strip() for line in argv[argv.index("sh"):]]
    assert command[:2] == ["sh", "-ec"]
    assert command.index("git config --global --add safe.directory /repo") < command.index(
        'exec nix develop --profile /work/nix-profile git+file:///repo -c ./scripts/mutants/mutants-all.sh "$@"'
    )


def test_a_container_name_conflict_cannot_stop_the_existing_runner(tree):
    script = tree.root / "scripts/mutants/mutants-container.sh"
    shutil.copy(ROOT / "scripts/mutants/mutants-container.sh", script)
    docker = tree.fake / "bin/docker"
    docker.write_text("#!/usr/bin/env bash\n"
                      "case \"$1\" in\n"
                      "image) printf 'nixos/nix@sha256:%064d\\n' 0;;\n"
                      "create) echo 'name is already in use' >&2; exit 125;;\n"
                      "rm) touch \"$FAKE/existing-runner-stopped\";;\n"
                      "esac\n")
    docker.chmod(0o755)
    done = subprocess.run(["bash", str(script)], cwd=tree.root, capture_output=True,
                          text=True, env=tree.env())
    assert done.returncode == 125
    assert not (tree.fake / "existing-runner-stopped").exists()


@pytest.mark.parametrize("status,copy_ok,expected", [(0, True, 0), (2, True, 2), (125, False, 125), (0, False, 1)])
def test_finished_launcher_copies_the_report_before_it_removes_the_container(tree, status, copy_ok, expected):
    script = tree.root / "scripts/mutants/mutants-container.sh"
    shutil.copy(ROOT / "scripts/mutants/mutants-container.sh", script)
    docker = tree.fake / "bin/docker"
    docker.write_text("#!/usr/bin/env bash\n"
                      "if [ \"$1\" = image ]; then printf 'nixos/nix@sha256:%064d\\n' 0; exit 0; fi\n"
                      f"if [ \"$1\" = start ]; then exit {status}; fi\n"
                      f"if [ \"$1\" = cp ]; then [ {int(copy_ok)} -eq 1 ] || exit 1; "
                      "mkdir -p \"$3/mutants.out\"; echo new > \"$3/mutants.out/caught.txt\"; exit 0; fi\n"
                      "if [ \"$1\" = rm ]; then printf '%s\\n' \"$3\" > \"$FAKE/removed-id\"; exit 0; fi\n"
                      "while [ $# -gt 0 ]; do\n"
                      "  if [ \"$1\" = --cidfile ]; then printf '%064d\\n' 1 > \"$2\"; fi\n"
                      "  shift\n"
                      "done\n")
    docker.chmod(0o755)
    report = tree.root / "target/mutants/mutants.out"
    report.mkdir(parents=True)
    (report / "caught.txt").write_text("previous\n")
    done = subprocess.run(["bash", str(script)], cwd=tree.root, capture_output=True,
                          text=True, env=tree.env())
    assert done.returncode == expected
    assert (report / "caught.txt").read_text() == ("new\n" if copy_ok else "previous\n")
    assert (tree.fake / "removed-id").read_text().strip() == f"{1:064d}"


@pytest.mark.parametrize("whole_group", [False, True])
@pytest.mark.parametrize("before_cid", [False, True])
def test_cancelled_launcher_removes_only_the_container_it_created(tree, whole_group, before_cid):
    import signal
    import time

    script = tree.root / "scripts/mutants/mutants-container.sh"
    shutil.copy(ROOT / "scripts/mutants/mutants-container.sh", script)
    docker = tree.fake / "bin/docker"
    docker.write_text("#!/usr/bin/env bash\n"
                      "if [ \"$1\" = image ]; then printf 'nixos/nix@sha256:%064d\\n' 0; exit 0; fi\n"
                      "if [ \"$1\" = rm ]; then printf '%s\\n' \"$3\" > \"$FAKE/removed-id\"; exit 0; fi\n"
                      "if [ \"$1\" = start ]; then touch \"$FAKE/tests-started\"; sleep 60; exit 0; fi\n"
                      "touch \"$FAKE/creation-started\"\n"
                      "sleep 0.3\n"
                      "while [ $# -gt 0 ]; do\n"
                      "  if [ \"$1\" = --cidfile ]; then printf '%064d\\n' 1 > \"$2\"; fi\n"
                      "  shift\n"
                      "done\n"
                      "touch \"$FAKE/container-created\"\n")
    docker.chmod(0o755)
    process = subprocess.Popen(["bash", str(script)], cwd=tree.root,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               env=tree.env(), start_new_session=True)
    try:
        marker = "creation-started" if before_cid else "tests-started"
        for _ in range(100):
            if (tree.fake / marker).exists():
                break
            time.sleep(0.01)
        assert (tree.fake / marker).exists()
        if whole_group:
            os.killpg(process.pid, signal.SIGTERM)
        else:
            process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=3) == 143
        assert (tree.fake / "removed-id").read_text().strip() == f"{1:064d}"
        if before_cid:
            assert not (tree.fake / "tests-started").exists()
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if process.poll() is None:
            process.wait()


def test_a_doc_only_defect_is_still_caught_through_the_shard_row(tree):
    tree.accept("[doc-control] the native runner passes; the doctest must still fail\n")
    (tree.fake / "doc-only-mutant").write_text(f"{F}\n")
    cargo = tree.fake / "bin/cargo"
    cargo.write_text("#!/usr/bin/env bash\n"
                     "printf '%s\\n' \"$@\" > \"$FAKE/doc-argv\"\n"
                     "echo 'doctest: protected output differs'\nexit 101\n")
    cargo.chmod(0o755)
    code, out = tree.run()
    assert code == 0, out
    assert "doctest: protected output differs" in out
    assert (tree.fake / "doc-argv").read_text().splitlines() == [
        "test", "--doc", "--verbose", "--package=cfbk-a", "--target=x86_64-unknown-linux-gnu"
    ]
    assert (tree.root / "target/mutants/mutants.out/caught.txt").read_text() == f"{F}\n"


@pytest.mark.parametrize("build_only", ["", "yes"])
@pytest.mark.parametrize("package", ["cfbk-fido", "cfbk-usb"])
def test_attestation_mutations_must_pass_the_feature_build(tree, build_only, package):
    tree.accept("[control] the attestation build must catch the mutation\n")
    (tree.fake / "doc-only-mutant").write_text(f"{F}\n")
    (tree.fake / "bin/cargo-nextest").write_text(
        '#!/usr/bin/env bash\necho "$*" >> "$FAKE/profiles"\n'
        'case "$*" in *pqc-long-attestation*) exit 100;; esac\n'
    )
    cargo = tree.fake / "bin/cargo"
    cargo.write_text("#!/usr/bin/env bash\nexit 0\n")
    cargo.chmod(0o755)
    code, out = tree.run(TEST_PACKAGE=f"{package}@0.1.0", OTHER_PACKAGE="cfbk-a", BUILD_ONLY=build_only)
    assert code == 0, out
    profiles = (tree.fake / "profiles").read_text().splitlines()
    assert "--features" not in profiles[0]
    assert "--package=cfbk-a" in profiles[0]
    attestation = profiles[-1]
    assert f"{package}/pqc-long-attestation" in attestation
    assert "--package=cfbk-a" not in attestation
    assert f"--package={package}@0.1.0" in attestation
    assert ("--no-run" in attestation) == bool(build_only)
    if package == "cfbk-fido":
        assert "cfbk-fido/pqc-self-attestation" in attestation
        assert "cfbk-fido/composite-pqc" in attestation
        assert "cfbk-fido/preview-sign" in attestation
        assert "cfbk-fido/advertise-pqc" in attestation
        assert "cfbk-fido/composite-pqc" in profiles[1]
        assert "pqc-long-attestation" not in profiles[1]
    assert (tree.root / "target/mutants/mutants.out/caught.txt").read_text() == f"{F}\n"


@pytest.mark.parametrize("build_only", ["", "yes"])
def test_fido_mutations_must_pass_both_builds(tree, build_only):
    tree.accept("[control] the feature build must catch the mutation\n")
    (tree.fake / "doc-only-mutant").write_text(f"{F}\n")
    (tree.fake / "bin/cargo-nextest").write_text(
        '#!/usr/bin/env bash\necho "$*" >> "$FAKE/profiles"\n'
        'case "$*" in *composite-pqc*) exit 100;; esac\n'
    )
    cargo = tree.fake / "bin/cargo"
    cargo.write_text("#!/usr/bin/env bash\nexit 0\n")
    cargo.chmod(0o755)
    code, out = tree.run(TEST_PACKAGE="cfbk-fido@0.1.0", OTHER_PACKAGE="cfbk-a", BUILD_ONLY=build_only)
    assert code == 0, out
    default, composite = (tree.fake / "profiles").read_text().splitlines()
    assert "--features" not in default
    assert "--package=cfbk-a" in default
    assert "--package=cfbk-a" not in composite
    assert "cfbk-fido/composite-pqc" in composite
    assert "cfbk-fido/preview-sign" in composite
    assert "cfbk-fido/advertise-pqc" in composite
    for invocation in (default, composite):
        assert ("--no-run" in invocation) == bool(build_only)
        assert "--package=cfbk-fido@0.1.0" in invocation
        assert "--target=x86_64-unknown-linux-gnu" in invocation
    assert (tree.root / "target/mutants/mutants.out/caught.txt").read_text() == f"{F}\n"


def test_a_native_failure_cannot_be_overwritten_by_passing_doctests(tree):
    tree.accept("[native-control] a native failure must end the mutation test\n")
    (tree.fake / "doc-only-mutant").write_text(f"{F}\n")
    (tree.fake / "bin/cargo-nextest").write_text("#!/usr/bin/env bash\n"
                                               "echo 'native: protected output differs'\nexit 100\n")
    cargo = tree.fake / "bin/cargo"
    cargo.write_text("#!/usr/bin/env bash\ntouch \"$FAKE/doc-invoked\"\nexit 0\n")
    cargo.chmod(0o755)
    code, out = tree.run()
    assert code == 0, out
    assert "native: protected output differs" in out
    assert not (tree.fake / "doc-invoked").exists()
    assert (tree.root / "target/mutants/mutants.out/caught.txt").read_text() == f"{F}\n"


def test_a_new_survivor_fails_the_shard(tree):
    tree.outcomes(missed=[F, G1, H], caught=[G2])
    code, out = tree.run()
    assert code == 1, out
    assert f"survived, and not in scripts/mutants/mutants-accepted.txt: {name(H)}" in out
    assert (tree.root / "target/mutants/new-survivors.txt").read_text() == f"{name(H)}\n"


def test_a_survivor_twice_is_counted_not_set_compared(tree):
    """`g` carries the same mutation twice and the file accepts one copy."""
    tree.outcomes(missed=[F, G1, G2], caught=[H])
    code, out = tree.run()
    assert code == 1, out
    assert f"survived, and not in scripts/mutants/mutants-accepted.txt: {name(G1)}" in out


def test_an_accepted_mutant_now_caught_is_stale(tree):
    """The ratchet: a test that kills an accepted survivor owes the deletion, or
    a later regression of it would pass as accepted."""
    tree.outcomes(missed=[G1], caught=[F, G2, H])
    code, out = tree.run()
    assert code == 1, out
    assert f"now caught — delete the entry: {name(F)}" in out


def test_an_accepted_mutant_no_longer_a_mutant_is_stale(tree):
    tree.accept(ACCEPTED + f"{name(H).replace('h -> u8', 'gone -> u8')}\n")
    code, out = tree.run(MUTANTS_SHARD="1/2")
    assert code == 1, out
    assert "no longer a mutant of the tree — delete the entry" in out


def test_the_roster_question_is_asked_of_shard_one_only(tree):
    """Many shards reporting the same gone entry are still one finding."""
    tree.accept(ACCEPTED + f"{name(H).replace('h -> u8', 'gone -> u8')}\n")
    code, out = tree.run(MUTANTS_SHARD="2/2")
    assert code == 0, out


def test_an_entry_needs_a_class(tree):
    tree.accept(f"{name(F)}\n{name(G1)}\n")
    code, out = tree.run()
    assert code == 1, out
    assert "every entry sits under a `[class] reason` line" in out


def test_the_shipped_baseline_parses(tree):
    """The file triage edits in ordinary pull requests: an entry outside its class
    would otherwise first fail the weekly row, hours into the sweep."""
    tree.accept((ROOT / "scripts/mutants/mutants-accepted.txt").read_text())
    code, out = tree.run()
    assert "every entry sits under" not in out, out
    assert "class line with no reason" not in out, out
    assert "survived, and not in scripts/mutants/mutants-accepted.txt" in out, out


def test_a_class_needs_its_reason(tree):
    tree.accept(ACCEPTED.replace("[masked] a guard a deeper guard repeats", "[masked]"))
    code, out = tree.run()
    assert code == 1, out
    assert "class line with no reason" in out


def test_a_run_with_no_summary_is_not_a_pass(tree):
    (tree.fake / "summary").unlink()
    code, out = tree.run()
    assert code == 1, out
    assert "produced no summary line" in out


def test_a_shard_that_tested_nothing_is_not_a_pass(tree):
    tree.summary("0 mutants tested in 1s")
    code, out = tree.run()
    assert code == 1, out
    assert "tested 0 mutants" in out


# --- --in-diff -------------------------------------------------------------------


def test_in_diff_with_no_mutant_on_its_lines_exits_0_without_a_run(tree):
    code, out = tree.run("--in-diff", "HEAD")
    assert code == 0, out
    assert "in-diff: 0 mutants on the lines" in out
    assert "--list" in (tree.fake / "argv").read_text()


def test_in_diff_a_list_that_failed_is_not_zero_mutants(tree):
    """The real tool lists nothing at rc 0 over an empty diff or one with no Rust
    in it, so a list that FAILED is a failure — not a green "0 mutants"."""
    (tree.fake / "list-fails").write_text("")
    code, out = tree.run("--in-diff", "HEAD")
    assert code != 0, out
    assert "in-diff: 0 mutants" not in out


def test_in_diff_reads_the_working_tree_and_the_files_git_has_not_seen(tree):
    """A fix's new module is the code that most needs a test that notices it,
    and `git diff` alone does not show a file git has never seen."""
    (tree.root / LIB).write_text("pub fn f() -> bool { true }\n")
    (tree.root / "crates/cfbk-a/src/new.rs").write_text("pub fn n() -> u8 { 7 }\n")
    (tree.fake / "diff-list").write_text(f"{F}\n")
    tree.outcomes(caught=[F])
    tree.summary("1 mutant tested in 1s: 1 caught")
    code, out = tree.run("--in-diff", "HEAD")
    assert code == 0, out
    seen = (tree.fake / "seen-diff").read_text()
    assert "+pub fn f() -> bool { true }" in seen
    assert "+pub fn n() -> u8 { 7 }" in seen


def test_in_diff_exits_2_on_a_survivor_and_names_it(tree):
    """No baseline here: every survivor on the lines the diff touches is read."""
    (tree.fake / "diff-list").write_text(f"{F}\n{H}\n")
    tree.outcomes(missed=[F], caught=[H])
    tree.summary("2 mutants tested in 1s: 1 missed, 1 caught")
    code, out = tree.run("--in-diff", "HEAD")
    assert code == 2, out
    assert f"  {name(F)}" in out
    code, out = tree.run("--in-diff", "HEAD", "--advisory")
    assert code == 0, out
    assert "::warning::" in out and f"  {name(F)}" in out


def test_advisory_timeout_is_a_warning_after_a_complete_shard(tree):
    (tree.fake / "diff-list").write_text(f"{F}\n")
    tree.outcomes(timeout=[F])
    tree.summary("1 mutant tested in 1s: 1 timeout")
    code, out = tree.run("--in-diff", "HEAD")
    assert code == 3, out
    code, out = tree.run("--in-diff", "HEAD", "--advisory")
    assert code == 0, out
    assert "::warning::" in out and "1 timeout" in out
    code, out = tree.run("--in-diff", "HEAD", "--required")
    assert code == 3, out


def test_advisory_does_not_accept_a_tool_error_with_a_summary(tree):
    (tree.fake / "diff-list").write_text(f"{F}\n")
    (tree.fake / "run-fails").touch()
    tree.outcomes(caught=[F])
    tree.summary("1 mutant tested in 1s: 1 caught")
    code, out = tree.run("--in-diff", "HEAD", "--advisory")
    assert code == 1, out
    assert "failed with exit code 70" in out


def test_in_diff_shards_both_listing_and_execution(tree):
    (tree.fake / "diff-list").write_text(f"{F}\n")
    tree.outcomes(caught=[F])
    tree.summary("1 mutant tested in 1s: 1 caught")
    code, out = tree.run("--in-diff", "HEAD", MUTANTS_SHARD="3/4")
    assert code == 0, out
    for file in ("argv", "list-argv"):
        args = (tree.fake / file).read_text().splitlines()
        assert args[args.index("--shard") + 1] == "2/4"
        assert args[args.index("--sharding") + 1] == "round-robin"


def test_in_diff_rejects_a_partial_shard_summary(tree):
    (tree.fake / "diff-list").write_text(f"{F}\n{H}\n")
    tree.outcomes(caught=[F])
    tree.summary("1 mutant tested in 1s: 1 caught")
    code, out = tree.run("--in-diff", "HEAD", "--advisory", MUTANTS_SHARD="1/2")
    assert code == 1, out
    assert "tested 1 of 2 listed mutants" in out


@pytest.mark.parametrize("selected,missed,caught,code,message", [
    ([F], [F], [], 0, "every survivor in this diff shard is accepted"),
    ([H], [H], [], 2, "unaccepted survivor in the PR diff"),
    ([G1], [G1], [], 2, "partial selection cannot establish baseline coverage"),
    ([G1, G2], [G1], [G2], 0, "every survivor in this diff shard is accepted"),
])
def test_required_in_diff_counts_accepted_copies(tree, selected, missed, caught, code, message):
    (tree.fake / "diff-list").write_text("\n".join(selected) + "\n")
    tree.outcomes(missed=missed, caught=caught)
    noun = "mutant" if len(selected) == 1 else "mutants"
    tree.summary(f"{len(selected)} {noun} tested in 1s: {len(missed)} missed, {len(caught)} caught")
    status, out = tree.run("--in-diff", "HEAD", "--required")
    assert status == code, out
    assert message in out, out


def test_pr_roster_counts_missing_copies_and_ignores_inherited_drift(tree):
    tree.accept(ACCEPTED + f"{name(G2)}\n")
    tree.git("add", "scripts/mutants/mutants-accepted.txt")
    tree.git("commit", "-qm", "base acceptance")
    roster = (tree.fake / "list").read_text().replace(f"{F}\n", "")
    (tree.fake / "base-list").write_text(roster)
    (tree.fake / "list").write_text(roster.replace(f"{G2}\n", ""))
    (tree.fake / "bin/uname").write_text("#!/usr/bin/env bash\necho Darwin\n")

    code, out = tree.run("--check-baseline", "HEAD")
    assert code == 1, out
    assert f"accepted mutant missing from the PR roster (1 more): {name(G1)}" in out
    assert name(F) not in out

    tree.accept(ACCEPTED)
    code, out = tree.run("--check-baseline", "HEAD")
    assert code == 0, out
    assert "no missing accepted mutants" in out


def test_pr_roster_reads_the_accepted_list_before_the_directory_move(tree):
    current = "scripts/mutants/mutants-accepted.txt"
    previous = "scripts/mutants-accepted.txt"
    tree.git("mv", current, previous)
    tree.git("commit", "-qm", "old layout")
    tree.git("mv", previous, current)
    code, out = tree.run("--check-baseline", "HEAD")
    assert code == 0, out
    assert "no missing accepted mutants" in out


def test_pr_roster_fails_when_the_list_fails(tree):
    (tree.fake / "list-fails").touch()
    code, out = tree.run("--check-baseline", "HEAD")
    assert code == 1, out
    assert "no missing accepted mutants" not in out
