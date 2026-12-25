// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[test]
fn stack_sample_remembers_a_reserved_frame_after_return() {
    let mut stack = Stack {
        low: SRAM_BASE,
        top: SRAM_BASE + 4096,
        initial_sp: SRAM_BASE + 4000,
        min_sp: SRAM_BASE + 4000,
    };
    stack.sample(SRAM_BASE + 512);
    stack.sample(SRAM_BASE + 4000);
    assert_eq!(stack.top - stack.min_sp, 3584);
    stack.sample(SRAM_BASE - 16);
    assert!(stack.min_sp < stack.low);
}
