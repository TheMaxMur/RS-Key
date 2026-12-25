#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

# Mutation testing over the host crates — the weekly deep-checks `mutants` row,
# and the same roster over the lines one diff touches.
#
#   nix develop -c ./scripts/mutants/mutants-container.sh
#   MUTANTS_SHARD=2/64 nix develop -c ./scripts/mutants/mutants-container.sh
#   nix develop -c ./scripts/mutants/mutants-container.sh --in-diff HEAD      # uncommitted work
#   nix develop -c ./scripts/mutants/mutants-container.sh --in-diff HEAD~1    # the last commit
#
# Coverage says a line ran. This says a test would notice if that line changed,
# which is a different question and the one this tree keeps getting wrong: the
# first full sweep (13 232 mutants, 2026-08-15) found `require_pin_inputs`
# replaceable by `Ok(())` with the gate green, and the trusted display's four
# applet loaders driven by no test at all.
#
# The sweep gates against scripts/mutants/mutants-accepted.txt, not against zero: 3247 of
# that first sweep's mutants survived and most are not defects — code behind an
# off `cfg`, a guard a deeper guard masks, a coordinate no test pins on purpose —
# so each is recorded there, under the class that says why. A shard fails on
# a survivor the file does not hold, on an entry a test now catches, and on an
# entry whose mutant no longer exists; the file's header says how to move one.
# It also fails on its own apparatus: a shard that tested nothing, or a run that
# produced no summary at all.
#
# `--in-diff <base>` (default `origin/main`) mutates only the lines the working
# tree changes against its merge base with <base>, untracked files under crates/
# included. A completed run returns cargo-mutants' verdict: 2 for survivors
# and 3 for test timeouts. On PRs, --required credits accepted survivors.
# --check-baseline compares the mutation lists without building or testing.
set -euo pipefail
cd "$(dirname "$0")/../.."

HOST="${HOST_TARGET:-$(rustc -vV | sed -n 's/^host: //p')}"
OUT="${MUTANTS_OUT:-target/mutants}"
ACCEPTED=scripts/mutants/mutants-accepted.txt

# Measured 13 232 on 2026-08-15 over these crates. A floor with margin, not a
# ratchet: its job is to catch a selection that collapsed — a `-p` roster that
# stopped matching, an exclude glob that ate the tree — not to police the count,
# which moves with every commit.
MUTANT_FLOOR=10000

base=""
policy=""
roster_only=false
case "${1:-}" in
  "") ;;
  --in-diff) base="${2:-origin/main}"; policy="${3:-}" ;;
  --check-baseline) base="${2:?--check-baseline requires a base commit}"; roster_only=true ;;
  *) echo "usage: $0 [--in-diff [<base>] [--advisory|--required]] | --check-baseline <base>" >&2; exit 2 ;;
esac
case "$policy" in
  ""|--advisory|--required) ;;
  *) echo "FAIL: unknown in-diff policy $policy" >&2; exit 2 ;;
esac

if ! command -v cargo-mutants >/dev/null; then
  echo "FAIL: cargo-mutants is not on PATH — this is not the dev shell." >&2
  echo "      run it as: nix develop -c $0" >&2
  exit 1
fi
# Speed-optimize the host fault sweeps; symbols cost disk space on each runner.
# Runtime assertions and overflow checks remain part of every mutated test.
export CARGO_PROFILE_TEST_OPT_LEVEL=3
export CARGO_PROFILE_TEST_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG_ASSERTIONS=true
export CARGO_PROFILE_TEST_OVERFLOW_CHECKS=true

# Host tests need this target and cannot exercise cfg(kani) harnesses.
# check.sh regenerates IBM Plex data byte for byte; UI tests share those tables.
# cargo-mutants already skips cfg(test) modules.
common=(
  -C "--target=$HOST"
  --copy-target=false
  --test-tool nextest
  -e '**/kani.rs'
  -e '**/*_kani.rs'
  -e '**/third_party/ibm-plex/font_data.rs'
)

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Derive packages inside the selected tree, since a PR can add or remove crates.
workspace_mutants() (
  local dir packages=()
  for dir in crates/*/; do
    dir="${dir%/}"
    packages+=(-p "${dir##*/}")
  done
  cargo-mutants mutants "${packages[@]}" "${common[@]}" "$@"
)

# A mutant's name without `:LINE:COL`, which moves with every edit above it.
names() { sed -E 's/^([^:]+):[0-9]+:[0-9]+: /\1: /; s/[[:space:]]+$//' "$@" | grep -v '^$' || true; }

read_accepted() {
  awk '
    /^[[:space:]]*(#|$)/ { next }
    /^\[/ { if ($0 ~ /^\[[^]]+\] [^[:space:]]/) class = 1; else { print "class line with no reason " NR ": " $0 > "/dev/stderr"; bad = 1 }; next }
    !class { print "entry outside a [class] line " NR ": " $0 > "/dev/stderr"; bad = 1; next }
    { sub(/[[:space:]]+$/, ""); print }
    END { exit bad }
  ' "$1" || { echo "::error::$1: every entry sits under a \`[class] reason\` line" >&2; return 1; }
}

list_roster() {
  local total
  workspace_mutants --list > "$1"
  total="$(grep -cE '^crates/' "$1" || true)"
  echo "roster: ${total} mutants (floor ${MUTANT_FLOOR})"
  if [ "$total" -lt "$MUTANT_FLOOR" ]; then
    echo "::error::--list yielded ${total} mutants, under the ${MUTANT_FLOOR} floor — the package roster or an exclude glob collapsed"
    return 1
  fi
}

if "$roster_only"; then
  mb="$(git merge-base "$base" HEAD)"
  mkdir "$tmp/base"
  git archive "$mb" | tar -xf - -C "$tmp/base"
  (
    cd "$tmp/base"
    list_roster "$tmp/base-list"
    # The merge base may predate the scripts/mutants/ directory.
    if [[ ! -f "$ACCEPTED" && -f scripts/mutants-accepted.txt ]]; then
      ACCEPTED=scripts/mutants-accepted.txt
    fi
    read_accepted "$ACCEPTED" > "$tmp/base-accepted"
  )
  list_roster "$tmp/list"
  read_accepted "$ACCEPTED" > "$tmp/accepted"
  names "$tmp/base-list" > "$tmp/base-roster"
  names "$tmp/list" > "$tmp/roster"
  awk '
    FILENAME == ARGV[1] { before[$0]++; next }
    FILENAME == ARGV[2] { before[$0]--; next }
    FILENAME == ARGV[3] { after[$0]++; next }
    { after[$0]-- }
    END {
      for (x in after) {
        inherited = before[x] > 0 ? before[x] : 0
        if (after[x] > inherited) {
          print "::error::accepted mutant missing from the PR roster (" (after[x] - inherited) " more): " x
          fail = 1
        }
      }
      exit fail
    }
  ' "$tmp/base-accepted" "$tmp/base-roster" "$tmp/accepted" "$tmp/roster"
  echo "baseline: the PR introduces no missing accepted mutants"
  exit 0
fi

./scripts/mutants/mutants-nextest.sh --check-limits
if ! command -v cargo-nextest >/dev/null; then
  echo "FAIL: cargo-nextest is not on PATH — this is not the dev shell." >&2
  exit 1
fi

export MUTANTS_NEXTEST_BIN="$(command -v cargo-nextest)"
mkdir "$tmp/bin"
ln -s "$PWD/scripts/mutants/mutants-nextest.sh" "$tmp/bin/cargo-nextest"
export PATH="$tmp/bin:$PATH"

# cargo-mutants creates its output directory but not the parent, and on a runner
# whose `target/` cache missed there is no parent to create it in: "create output
# parent directory target/mutants: No such file or directory", five shards of the
# first real run. The apparatus check below is what caught it — the row failed as
# "no summary line" rather than passing with nothing tested.
mkdir -p "$OUT"

# cargo-mutants returns nonzero for ordinary mutation verdicts. Require a
# summary so a failed run cannot pass as "none survived".
run_summary() {
  local summary
  summary="$(grep -E '^[0-9]+ mutants? tested' "$tmp/log" | tail -1 || true)"
  if [ -z "$summary" ]; then
    echo "::error::$1 produced no summary line — the run did not finish" >&2
    exit 1
  fi
  if [ "${summary%% *}" -eq 0 ]; then
    echo "::error::$1 tested 0 mutants" >&2
    exit 1
  fi
  printf '%s' "$summary"
}

MUTANTS_SHARD="${MUTANTS_SHARD:-1/1}"
shard_i="${MUTANTS_SHARD%%/*}"
shard_n="${MUTANTS_SHARD##*/}"
if ! [[ "$MUTANTS_SHARD" =~ ^[1-9][0-9]*/[1-9][0-9]*$ ]] || ! [ "$shard_i" -le "$shard_n" ] 2>/dev/null; then
  echo "::error::MUTANTS_SHARD=$MUTANTS_SHARD is not i/k with 1 <= i <= k"
  exit 1
fi
# cargo-mutants numbers shards from zero.
shard="$((shard_i - 1))/$shard_n"

if [ -n "$base" ]; then
  mb="$(git merge-base "$base" HEAD)"
  {
    git diff "$mb"
    # `git diff` does not show a file git has never seen, and a fix's new
    # module is exactly the code that most needs a test that notices it.
    git ls-files --others --exclude-standard -- 'crates/*.rs' | while read -r f; do
      git diff --no-index -- /dev/null "$f" || true
    done
  } > "$tmp/diff"
  # Not piped into the count: an empty diff or one with no Rust in it lists
  # nothing at rc 0, so a failing list is a failure, not "no mutants".
  selection=(--in-diff "$tmp/diff" --shard "$shard" --sharding round-robin)
  workspace_mutants --list "${selection[@]}" > "$tmp/list"
  n="$(grep -cE '^crates/' "$tmp/list" || true)"
  echo "in-diff: ${n} mutants on the lines this tree changes against ${base} (${mb:0:12})"
  [ "$n" -gt 0 ] || exit 0
  status=0
  workspace_mutants "${selection[@]}" \
    -j 1 --output "$OUT" 2>&1 | tee "$tmp/log" || status=$?
  summary="$(run_summary "the in-diff run")"
  if [ "${summary%% *}" -ne "$n" ]; then
    echo "::error::in-diff shard $MUTANTS_SHARD tested ${summary%% *} of $n listed mutants" >&2
    exit 1
  fi
  case "$status" in
    0|2|3) ;;
    *) echo "::error::in-diff run failed with exit code $status" >&2; exit 1 ;;
  esac
  echo "mutants: in-diff, ${summary}"
  names "$OUT/mutants.out/missed.txt" > "$tmp/missed"
  if [ -s "$tmp/missed" ]; then
    echo "$(grep -c . "$tmp/missed") mutant(s) on this diff's lines survived — each is a test to write or a reason to state:"
    sed 's/^/  /' "$tmp/missed"
  fi
  if [ "$policy" = --advisory ] && [ "$status" -ne 0 ]; then
    echo "::warning::Mutation shard $MUTANTS_SHARD — $summary"
    exit 0
  fi
  if [ "$policy" = --required ] && [ "$status" -eq 2 ]; then
    if [ ! -s "$tmp/missed" ]; then
      echo "::error::in-diff run reported survivors without a surviving mutant list"
      exit 1
    fi
    read_accepted "$ACCEPTED" > "$tmp/accepted"
    list_roster "$tmp/full-list"
    names "$tmp/full-list" > "$tmp/roster"
    names "$tmp/list" > "$tmp/selected"
    # An untested copy can use up an acceptance for a repeated mutant name.
    awk '
      FILENAME == ARGV[1] { accepted[$0]++; next }
      FILENAME == ARGV[2] { total[$0]++; next }
      FILENAME == ARGV[3] { selected[$0]++; next }
      { missed[$0]++ }
      END {
        for (x in missed) {
          if (missed[x] > accepted[x]) {
            print "::error::unaccepted survivor in the PR diff: " x
            fail = 1
          } else if (missed[x] + total[x] - selected[x] > accepted[x]) {
            print "::error::partial selection cannot establish baseline coverage for: " x
            fail = 1
          }
        }
        exit fail
      }
    ' "$tmp/accepted" "$tmp/roster" "$tmp/selected" "$tmp/missed" || exit 2
    echo "baseline: every survivor in this diff shard is accepted"
    exit 0
  fi
  exit "$status"
fi

list_roster "$tmp/list"

# Keep each file's repeated baseline names together, balancing candidate counts.
# Splitting one name across runners loses its global accepted-survivor count.
python - "$tmp/list" "$shard_i" "$shard_n" > "$tmp/files" <<'PY'
from collections import Counter
from pathlib import Path
import sys

counts = Counter(line.split(":", 1)[0] for line in Path(sys.argv[1]).read_text().splitlines()
                 if line.startswith("crates/"))
shards = [[] for _ in range(int(sys.argv[3]))]
loads = [0] * len(shards)
for path, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
    owner = min(range(len(shards)), key=loads.__getitem__)
    shards[owner].append(path)
    loads[owner] += count
print("\n".join(shards[int(sys.argv[2]) - 1]))
PY
selection=()
while IFS= read -r file; do
  [ -n "$file" ] && selection+=(-f "$file")
done < "$tmp/files"
if [ "${#selection[@]}" -eq 0 ]; then
  echo "::error::shard $MUTANTS_SHARD has no source files — reduce the shard count" >&2
  exit 1
fi
workspace_mutants "${selection[@]}" \
  -j 1 --output "$OUT" 2>&1 | tee "$tmp/log" || true
summary="$(run_summary "shard ${MUTANTS_SHARD}")"
echo "mutants: shard ${MUTANTS_SHARD}, ${summary}"

# Per shard, since a shard sees only its slice; "no longer a mutant" is asked
# once, of the whole roster. Counted, not set-compared: one function can carry
# the same mutation twice, and one copy caught is not both.
res="$OUT/mutants.out"
rm -f "$OUT/new-survivors.txt"
names "$res/missed.txt" > "$tmp/missed"
names "$res/caught.txt" > "$tmp/caught"
names "$tmp/list" > "$tmp/roster"
read_accepted "$ACCEPTED" > "$tmp/accepted"
awk -v first="$([ "$shard_i" -eq 1 ] && echo 1 || echo 0)" -v file="$ACCEPTED" -v new_out="$OUT/new-survivors.txt" '
  FILENAME == ARGV[1] { a[$0]++; next }
  FILENAME == ARGV[2] { m[$0]++; next }
  FILENAME == ARGV[3] { c[$0]++; next }
  { r[$0]++ }
  END {
    for (x in m) if (m[x] > a[x]) {
      for (i = a[x]; i < m[x]; i++) { print "::error::survived, and not in " file ": " x; print x > new_out }
      fail = 1
    }
    for (x in a) {
      if (c[x] && a[x] > m[x]) { print "::error::in " file " and now caught — delete the entry: " x; fail = 1 }
      if (first && !r[x]) { print "::error::in " file " and no longer a mutant of the tree — delete the entry: " x; fail = 1 }
    }
    exit fail
  }
' "$tmp/accepted" "$tmp/missed" "$tmp/caught" "$tmp/roster" && verdict=ok || verdict=red

{
  echo "### mutants shard ${MUTANTS_SHARD}"
  echo
  echo '```'
  echo "$summary"
  echo '```'
  echo
  echo "Gated against \`$ACCEPTED\`: baseline ${verdict}. See docs/testing.md."
} >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
if [ "$verdict" != ok ]; then
  echo "FAIL: shard ${MUTANTS_SHARD} disagrees with $ACCEPTED; the new survivors, one per line, are in $OUT/new-survivors.txt" >&2
  exit 1
fi
echo "baseline: every survivor of shard ${MUTANTS_SHARD} is accepted, and no entry it can see is stale"
