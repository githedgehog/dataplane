// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Scratch code to see how GitHub renders coverage on a pull request.
//!
//! **Do not merge.**  Each function exercises one coverage shape; the tests at
//! the bottom cover exactly what the names say.

/// Fully covered: every line and both branches run.
#[must_use]
pub const fn fully_covered(errno: i32) -> &'static str {
    if errno == 0 { "success" } else { "failure" }
}

/// Partially covered: the tests never reach the `EPERM` and fallback arms.
#[must_use]
pub const fn partially_covered(errno: i32) -> &'static str {
    match errno {
        0 => "success",
        2 => "no such file",
        1 => "not permitted",
        _ => "something else",
    }
}

/// Every line runs, but one side of the `&&` is never false.
///
/// Line coverage reads 100% here; only branch coverage sees the gap.
#[must_use]
pub const fn branch_gap(errno: i32, retry: bool) -> bool {
    let retryable = errno == 4 || errno == 11;
    retryable && retry
}

/// Never called: every line should show as uncovered.
#[must_use]
pub const fn never_covered(errno: i32) -> i32 {
    let negated = -errno;
    let doubled = negated * 2;
    let offset = doubled + 1;
    if offset < 0 { offset } else { errno }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_fully_covered() {
        assert_eq!(fully_covered(0), "success");
        assert_eq!(fully_covered(1), "failure");
    }

    #[test]
    fn covers_part_of_partially_covered() {
        assert_eq!(partially_covered(0), "success");
        assert_eq!(partially_covered(2), "no such file");
    }

    #[test]
    fn covers_branch_gap_lines_only() {
        assert!(branch_gap(4, true));
        assert!(branch_gap(11, true));
    }
}
