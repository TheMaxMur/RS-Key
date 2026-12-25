<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Verified compilation decision

## The decision

Keep the RP2350 firmware kernels in Rust. The Stage 11C review found no
verified compiler path for the Cortex-M33 that would reduce the amount of
code and tooling we have to trust. No port is planned.

**cfb-Key is not formally verified.** Kani checks properties of Rust's
intermediate representation (MIR). A compiler error could still change the
behaviour of the linked firmware. The assumption `PLAT-TOOLCHAIN-001` in
`assurance/platform.toml` remains pending.

## Why a port would add work and risk

The [CompCert](https://compcert.org/man/) targets reviewed for this decision
did not include the firmware's Armv8-M Mainline target,
`thumbv8m.main-none-eabihf`. We also need a compiler that independent
builders can obtain and use to reproduce a release.

A verified C compiler would cover only the C it receives. Porting the FIDO
gates would require translating Rust traits and specifying how state crosses
the language boundary. A port of the wipe routines would also have to
preserve when Rust drops each secret. An F\*/Low\* implementation would add
an extraction step whose correctness needs its own justification.

The rest of the firmware would still depend on rustc and LLVM, and the
Secure gateway would still use its native toolchain. Any new compiler,
generated sources and foreign calls would need to appear in the
[toolchain inventory and release checks](supply-chain.md#the-toolchain-that-builds-it).
Those checks establish which inputs produced an image. They cannot establish
that the image preserves the source semantics.

## When to reconsider

Revisit the decision if a verified backend supports the target under terms
compatible with reproducible releases, or if another project requirement
already pays the cost of integrating that toolchain.

The ML-DSA reduction routines are a possible first pilot because they use
integer operations with a small interface. A pilot should identify the
additional property it establishes, preserve the existing Rust test and
proof coverage, and measure device performance. Its conclusion would apply
only to the kernel and build it examined.
