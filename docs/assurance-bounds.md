<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Bounds

**RS-Key is not formally verified.** These bounds apply to individual checks.

Each method in [the evidence bundles](https://github.com/TheMaxMur/RS-Key/tree/main/assurance/bundle)
pairs a `bound_*` value with a `stops_*` explanation of what it leaves
unproved. The book displays these pairs by property and method. To check
and print the same tables locally, run
`python scripts/checks/bounds_gate.py --report` in the development shell.

## Where the model is narrower than the firmware

Each entry in `assurance/abstractions.toml` identifies the restriction,
its disposition and the evidence or open obligation behind it.

<!-- model-limits -->

## Bounds by property and method

<!-- assurance-bounds -->
