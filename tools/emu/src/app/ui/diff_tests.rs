// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
fn nested_additions_and_deletions_are_not_null_or_positional_line_changes() {
    let a = json!({"x":[{"id":null,"v":true}],"z":3});
    let b = json!({"x":[{"v":false,"y":null}],"z":3});
    let mut changes = vec![];
    compare("", Some(&a), Some(&b), &mut changes);
    assert_eq!(
        changes
            .iter()
            .map(|c| (c.path.as_str(), c.old.as_str(), c.new.as_str()))
            .collect::<Vec<_>>(),
        [
            ("x[0].id", "null", "missing"),
            ("x[0].v", "true", "false"),
            ("x[0].y", "missing", "null")
        ]
    );
    let mut lines = vec![];
    mark(&a, Some(&b), &mut lines);
    assert_eq!(lines.len(), format!("{a:#}").lines().count());
    assert_eq!(lines.iter().filter(|v| **v).count(), 2);
    assert!(!lines[lines.len() - 2]);
}
