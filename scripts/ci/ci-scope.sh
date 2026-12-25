#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

# Which CI jobs a change can possibly affect.
#
# Reads one changed path per line on stdin and writes `name=true|false` lines —
# GITHUB_OUTPUT's format — for the workflows to gate on. The rules live here
# rather than in a `paths:` filter or a third-party action for two reasons: they
# are testable (`--self-test`, which `check.sh` runs), and adding an action to a
# repository that pins every SHA and vets every dependency is a trust decision
# this does not need.
#
# **Fails open.** An unrecognised path turns everything on, and so does an empty
# input: the failure mode of a wrong rule here is a job that silently does not
# run, and a false green is worse than a wasted runner.
set -euo pipefail

# Paths that cannot change what any build produces. Everything else is code
# until proven otherwise — the list is deliberately short, and a new top-level
# directory lands outside it.
DOCS_ONLY='^(docs/|assets/|book\.toml$|[^/]*\.md$|\.github/workflows/pages\.yml$)'

# The firmware image and everything it is built from. Only the parts of `nix/`
# that reach a build are in: `flake.lock` and `devshells.nix` pin the toolchain,
# so a compiler bump changes every image without touching a line of Rust — while
# `ccid.nix` or `host-tools.nix` cannot change an image at all.
FIRMWARE='^(firmware/|crates/|Cargo\.(toml|lock)$|rust-toolchain|nix/(firmware|devshells)\.nix$|flake\.(nix|lock)$|third_party/sequential-storage|\.github/workflows/ci\.yml$)'

# What the emulator runs, and what it runs against. `crates/` is in because the
# emulator IS those crates; `tests/` and `third_party/` are the suites themselves.
EMULATOR='^(tools/emu/|tests/|third_party/|crates/|firmware/|formal/|scripts/(testing/(emu-suites|image-suites|usbip-suites|usbip-guest)|formal/security_trace|check)\.(sh|py)$|nix/|flake\.(nix|lock)$|Cargo\.(toml|lock)$|\.github/workflows/emulator\.yml$)'

# What the Kani proofs are about: the crate libraries they run over, the manifests
# that decide what is compiled into them, and the tier script itself. Not
# `firmware/` — thumbv8m-only, and no harness can live there — and not the nix
# tree, since Kani is the one tool deliberately outside it.
PROOFS='^(crates/|Cargo\.(toml|lock)$|scripts/testing/kani\.sh$|\.github/workflows/ci\.yml$)'
MUTANTS='^(crates/|Cargo\.(toml|lock)$|\.cargo/|\.config/nextest\.toml$|rust-toolchain\.toml$|nix/devshells\.nix$|flake\.(nix|lock)$|scripts/(mutants/mutants-[^/]+|ci/ci-scope\.sh)$|\.github/workflows/mutants\.yml$)'

# The security-state surface the sequence proofs model, and the reason those are
# worth twelve minutes on a pull request rather than a day later: the FIDO token
# and credential-management state machine, the filesystem its records live in, the
# KV store under that, and the wiper that is meant to leave none of it behind.
PROOFS_STATE='^(crates/cfbk-(fido|fs|store)/|cfbk-wipe/|scripts/testing/kani\.sh$)'

# These host and registry paths still run the ordinary checks and assurance.
HOST_ONLY='^(tools/(cfbk|tui|cfb-key-sdk)/|assurance/|scripts/(checks/|tests/|(check-assurance|reproduce)\.sh$))'
GUIDE='^docs/guides/[[:alnum:]_-]+\.md$'

classify() {
  local files firmware=false emulator=false proofs=false proofs_state=false mutants=false
  local docs_only=true n=0 known
  files="$(cat)"
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    n=$((n + 1))
    [[ "$f" =~ $DOCS_ONLY ]] && continue
    docs_only=false
    known=false
    if [[ "$f" =~ $FIRMWARE ]]; then firmware=true; known=true; fi
    if [[ "$f" =~ $EMULATOR ]]; then emulator=true; known=true; fi
    if [[ "$f" =~ $PROOFS ]]; then proofs=true; known=true; fi
    if [[ "$f" =~ $PROOFS_STATE ]]; then proofs_state=true; known=true; fi
    if [[ "$f" =~ $MUTANTS ]]; then mutants=true; known=true; fi
    if [ "$known" = false ] && ! [[ "$f" =~ $HOST_ONLY ]]; then
      n=0
      break
    fi
  done <<<"$files"

  # A single unknown path is as uncertain as an empty diff.
  if [ "$n" -eq 0 ]; then
    firmware=true
    emulator=true
    docs_only=false
    proofs=true
    proofs_state=true
    mutants=true
  fi

  # The state tier is a step inside the job the `proofs` output gates, so a change
  # that wants it has to turn the job on as well. `cfbk-wipe/` is outside `crates/`
  # and would otherwise ask for a step in a job that never ran.
  [ "$proofs_state" = true ] && proofs=true

  echo "firmware=$firmware"
  echo "emulator=$emulator"
  echo "docs_only=$docs_only"
  echo "proofs=$proofs"
  echo "proofs_state=$proofs_state"
  echo "mutants=$mutants"
}

github_scope() {
  local files="" baseline="" merge_base scope integration_scope cumulative guides_only=false
  case "$GITHUB_EVENT_NAME:$GITHUB_REF" in
    pull_request:*)
      if [ -n "${BASE_SHA:-}" ]; then
        baseline="$(git merge-base "$BASE_SHA" HEAD)" || return 1
      else
        baseline="$(git merge-base "origin/$BASE" HEAD 2>/dev/null)" || baseline=""
      fi
      ;;
    push:*) baseline="$(git rev-parse --verify "${BEFORE:-}^{commit}" 2>/dev/null)" || baseline="" ;;
  esac
  if [ -n "$baseline" ]; then
    files="$(git diff --name-only --no-renames "$baseline" HEAD 2>/dev/null)" || files=""
  fi
  printf '%s\n' "$files" >&2
  scope="$(printf '%s\n' "$files" | classify)"
  integration_scope="$scope"

  # Only modifications qualify. With --no-renames a move is a deletion and
  # an addition. A missing base, an empty diff or a Git error keeps assurance.
  if [ "$GITHUB_EVENT_NAME" = pull_request ] && [ -n "$files" ] &&
      git diff --quiet --no-renames --diff-filter=m "$baseline" HEAD; then
    guides_only=true
    while IFS= read -r path; do
      [[ "$path" =~ $GUIDE ]] || guides_only=false
    done <<<"$files"
  fi
  echo "guides_only=$guides_only"

  # Kani and the ARM image suite check the candidate as a whole. The build
  # matrix and diff mutants still follow the incoming push to avoid repeat work.
  if [ "$GITHUB_EVENT_NAME:$GITHUB_REF" = push:refs/heads/develop ]; then
    merge_base="$(git merge-base origin/main HEAD 2>/dev/null)" || merge_base=""
    cumulative="$(git diff --name-only --no-renames "$merge_base" HEAD 2>/dev/null)" || cumulative=""
    if [ -n "$files" ] && [ -n "$cumulative" ]; then
      integration_scope="$(printf '%s\n' "$files" "$cumulative" | classify)"
    else
      integration_scope="$(classify </dev/null)"
    fi
    baseline="${baseline:-$merge_base}"
  fi
  printf '%s\n' "$scope" | sed -n '/^firmware=/p; /^emulator=/p; /^docs_only=/p; /^mutants=/p'
  printf '%s\n' "$integration_scope" | sed -n '/^proofs=/p; /^proofs_state=/p; s/^emulator=/image=/p'
  printf 'mutants_base=%s\n' "$baseline"
  mutant_shards "$baseline"
}

mutant_shards() {
  local baseline="$1" stats="" shards=32
  # Estimate only the runner count. Every shard receives the same complete diff.
  if [ -n "$baseline" ] && stats="$(git diff --numstat "$baseline" HEAD -- ':(glob)crates/**/*.rs' \
    ':(exclude,glob)**/*_kani.rs' ':(exclude,glob)**/kani.rs' \
    ':(exclude,glob)**/*_tests.rs' ':(exclude,glob)**/tests.rs')"; then
    shards="$(awk '{ lines += $1 } END { n = int((lines + 1023) / 1024); print (n < 1 ? 1 : (n > 32 ? 32 : n)) }' <<<"$stats")"
  fi
  awk -v n="$shards" 'BEGIN {
    printf "mutants_shards=["
    for (i = 1; i <= n; i++) printf "%s\"%d/%d\"", i == 1 ? "" : ",", i, n
    print "]"
  }'
}

self_test() {
  local fails=0
  # case | stdin | expected substring(s), space-separated
  check() {
    local name="$1" input="$2" want="$3" got
    got="$(printf '%s\n' "$input" | classify | tr '\n' ' ')"
    for w in $want; do
      case " $got " in
        *" $w "*) ;;
        *)
          echo "FAIL $name: want '$w' in '$got'"
          fails=$((fails + 1))
          ;;
      esac
    done
  }

  check "a doc alone"          "docs/guides/display.md"      "firmware=false emulator=false docs_only=true"
  check "the README"           "README.md"                   "docs_only=true"
  check "a screenshot"         "docs/images/display-pin.png" "docs_only=true"
  check "a doc + a crate"      "docs/x.md
crates/cfbk-fido/src/getinfo.rs"                              "firmware=true emulator=true docs_only=false"
  check "the firmware"         "firmware/src/main.rs"        "firmware=true docs_only=false"
  check "an on-device test"    "tests/10_fido_getinfo.py"    "firmware=false emulator=true docs_only=false"
  check "the image runner"     "scripts/testing/image-suites.sh"    "firmware=false emulator=true docs_only=false"
  check "the host CLI"         "tools/cfbk/led.py"            "firmware=false emulator=false docs_only=false"
  check "the toolchain pin"    "flake.lock"                  "firmware=true emulator=true docs_only=false"
  # The nix tree is split: what pins the toolchain reaches every image, what
  # packages a host tool reaches none of them.
  check "nix/firmware.nix"     "nix/firmware.nix"            "firmware=true"
  check "nix/ccid.nix"         "nix/ccid.nix"                "firmware=false emulator=true"
  check "nix/host-tools.nix"   "nix/host-tools.nix"          "firmware=false"
  check "this file"            "scripts/ci/ci-scope.sh"         "firmware=false emulator=false docs_only=false"
  check "nothing known"        ""                            "firmware=true emulator=true docs_only=false"
  check "a new top-level dir"  "somewhere-new/thing.rs"      "docs_only=false firmware=true emulator=true proofs=true proofs_state=true mutants=true"
  check "a shared generator"   "scripts/generators/generate_ui_fonts.py" "firmware=true emulator=true proofs=true proofs_state=true mutants=true"
  # The Kani tiers. A crate change runs the fast tier; only the four paths the
  # sequence proofs are about also run the slow one, and each of them has to turn
  # the job on as well as the step.
  check "a proven crate"       "crates/cfbk-oath/src/lib.rs"  "proofs=true proofs_state=false"
  check "the fido state"       "crates/cfbk-fido/src/state.rs" "proofs=true proofs_state=true"
  check "the filesystem"       "crates/cfbk-fs/src/fs.rs"     "proofs=true proofs_state=true"
  check "the kv store"         "crates/cfbk-store/src/lib.rs" "proofs=true proofs_state=true"
  check "the wiper"            "cfbk-wipe/src/main.rs"        "proofs=true proofs_state=true"
  check "the tier script"      "scripts/testing/kani.sh"             "proofs=true proofs_state=true"
  check "a doc alone, proofs"  "docs/guides/display.md"      "proofs=false proofs_state=false"
  check "the host CLI, proofs" "tools/cfbk/led.py"            "proofs=false proofs_state=false"
  check "nothing known, proofs" ""                           "proofs=true proofs_state=true"
  check "accepted mutants"      "scripts/mutants/mutants-accepted.txt" "mutants=true proofs=false"
  check "mutation toolchain"    "flake.lock"                  "mutants=true"
  check "mutation workflow"     ".github/workflows/mutants.yml" "mutants=true"
  check "a doc alone, mutants"  "docs/guides/display.md"       "mutants=false"

  if [ "$fails" -eq 0 ]; then
    echo "ci-scope: self-test ok"
  else
    echo "ci-scope: $fails failure(s)" >&2
    return 1
  fi
}

case "${1:-}" in
  --self-test) self_test ;;
  --github) github_scope ;;
  "") classify ;;
  *)
    echo "usage: $0 [--self-test | --github]   # changed paths on stdin by default" >&2
    exit 2
    ;;
esac
