#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/ci/gate-lib.sh

# Supply chain. Both checks read docs/supply-chain.md and release inputs.
run "toolchain TCB registry"   python scripts/checks/toolchain_gate.py
run "release manifest"        python scripts/checks/release_gate.py

# All readers in this process tree must use the same validated TLC inputs.
matrix=$(mktemp -d)
trap 'rm -rf "$matrix"' EXIT
run "generated TLC configs"    python scripts/checks/config_gen_gate.py --output "$matrix"
export CFBK_TLC_MATRIX="$matrix"

run "formal citations"         python scripts/checks/citation_gate.py
run "assurance registry"       python scripts/checks/assurance_gate.py
run "build-configuration matrix" python scripts/checks/matrix_gate.py
run "threat-model traceability" python scripts/checks/threat_gate.py
run "standing assumptions"     python scripts/checks/assumption_gate.py
run "platform assumptions"     python scripts/checks/platform_gate.py

run "formal scopes"            python scripts/checks/scope_gate.py
run "transport bridge"         python scripts/checks/transport_bridge_gate.py
run "narrow abstractions"      python scripts/checks/narrow_gate.py
run "TLA verdict registry"     python scripts/checks/verdict_gate.py
run "comutants lint"           python scripts/checks/comutate.py --lint
run "seam trace map"           python scripts/formal/trace_map.py
run "security trace refinement" python scripts/formal/security_trace.py --check-data formal/TraceSecurityData.tla formal/traces/security-phase4.jsonl
run "ghost completeness"       python scripts/checks/ghost_gate.py
run "model exceptions"         python scripts/checks/model_exception_gate.py

run "slice evidence bundle"    python scripts/checks/bundle_gate.py
run "evidence vector"          python scripts/checks/evidence_gate.py
run "bundle bounds table"      python scripts/checks/bounds_gate.py
run "recorded TLC runs"       python scripts/checks/run_count_gate.py
run "published claims"         python scripts/checks/claims_gate.py

run "token refinement export" ./scripts/formal/token_refinement.sh --check
run "token refinement completeness" python scripts/checks/token_refinement_gate.py

# The other half of the same suite runs under check.sh.
run "pytest (assurance scripts)" python -m pytest scripts -q -m assurance -o gate_suite=true \
  --basetemp="$GATE_PYTEST_TMP/assurance" "${GATE_PYTEST_KEEP[@]}"

echo
echo "ALL ASSURANCE CHECKS PASSED"
