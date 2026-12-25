<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Reviewing a property

Start with the claim in [properties.toml](properties.toml). Use its ID to
find the relevant builds, evidence and assumptions. Check the revision and
scope of each observation before relying on it.

| Question | Where to look |
|---|---|
| Which threat and property? | [Threat clauses](threat_clauses.toml), [threat model](../docs/threat-model.md) and [property registry](properties.toml) |
| What did the model explore? | [Models](../formal/README.md), [recorded tiers](../formal/runs.toml), [scope](../formal/scopes.txt), [abstractions](abstractions.toml) and [exceptions](model_exceptions.toml) |
| Which code and build? | [Configuration ledger](configurations.toml), [crate boundaries](crates.toml), [owner bindings](owner_binding.toml) and [image checks](image.toml) |
| What was measured? | [Bundles](bundle/), [raw logs](bundle/logs/), [board observations](board/) and [campaign reports](reports/README.md) |
| What is assumed? | [Model assumptions](assumptions.toml), [platform assumptions](platform.toml) and [toolchain](toolchain.toml) |

## Example review

1. Follow [the hostile host's protocol gates](../docs/threat-model.md#TM-HOST-GATES)
   to `SEC-FIDO-001`. Its status is `BOUNDED`. Look up `NoAuthorizationBypass`
   in [the security model](../formal/CfbKeySecurityState.tla) and the
   `Shipped.cfg` result in [the run ledger](../formal/runs.toml).
2. For the RP walk, compare `CredMgmtState::may_walk_rps` in
   [state.rs](../crates/cfbk-fido/src/state.rs) with
   `no_authorization_bypass_walk_owner` in [state_kani.rs](../crates/cfbk-fido/src/state_kani.rs).
   The [bundle](bundle/SEC-FIDO-001.toml) pairs `bound_sequence` with
   `stops_sequence`. Five dispatches leave defects requiring a sixth open.
3. Match the SHA-256 in that bundle to the [compressed Kani log](bundle/logs/kani-state-tier.log.gz).
   Read `NoAuthorizationBypass/B1` in the decompressed log. The
   [code mutation](../formal/comutants.toml) `BugCmWalkIgnoresChannel`
   should fail that assertion when the wrong channel gets access.
4. The bundle records the default `firmware` build at `f52b720`. Check the
   [build matrix](../docs/assurance-matrix.md) for the current disposition.
   A gap leaves the claim open. The bundle excludes FFI, the binary,
   integration and hardware. [PLAT-TOOL-003](platform.toml) records the
   remaining assumption about Kani and its solver.

## Reproduction

Run `nix develop -c ./scripts/check-assurance.sh` to validate the records.
Build the [book](../docs/formal.md) with `nix develop -c ./scripts/docs.sh build`.
The [reproduction guide](../docs/reproducing.md) separates software reruns
from evidence that requires hardware. Edit source records and retain cited
logs when updating evidence.
