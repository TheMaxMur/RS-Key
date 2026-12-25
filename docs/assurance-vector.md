<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Assurance vector

**cfb-Key is not formally verified.** See the [limitations](limitations.md) and
[threat model](threat-model.md) for the scope of these results.

A property can have evidence at several layers. For example, a model can
rule out a bad state, a Rust test can exercise the matching transition,
and a board test can check the hardware event that triggers it. Each
result has its own scope.

The table below lists that evidence by property. Use the property ID to find its model
and code references, evidence bundle, tool or platform dependencies and
remaining gaps. The [assurance matrix](assurance-matrix.md) shows how
the scope changes across build configurations. The
[formal model](formal.md) explains what the models represent.

<!-- assurance-vector -->

## Property and crate coverage

The registry records what each property claims. The counts below show
which source files, tests and proof harnesses reference it. A reference
does not establish that the check passed on a particular revision.

<!-- property-coverage -->

## Model and code mutations

The table covers the `Mut_*.cfg` family. RED means the model should
exhibit a counterexample. The expected code result comes from
`formal/comutants.toml`.

Run `python scripts/checks/comutate.py run` to test every registered
code change. The output lists each entry across all families. Entries
marked `unreachable` have no patch to run. The final table and its totals
cover only `Mut_*.cfg` and appear after every patch has been measured.
A tool failure or an unexpected verdict fails the run.

<!-- code-mutations -->
