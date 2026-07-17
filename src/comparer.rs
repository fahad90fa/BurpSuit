//! Line-based diff for the Comparer tab.

use serde::Serialize;

#[derive(Serialize)]
pub struct DiffLine {
    /// "equal", "delete" (only in A) or "insert" (only in B).
    pub op: String,
    pub text: String,
}

/// Produce a line-level diff of two texts using a longest-common-subsequence.
pub fn diff_lines(a: &str, b: &str) -> Vec<DiffLine> {
    let a_lines: Vec<&str> = a.split('\n').collect();
    let b_lines: Vec<&str> = b.split('\n').collect();
    let n = a_lines.len();
    let m = b_lines.len();

    // LCS length table.
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a_lines[i] == b_lines[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    // Walk the table to emit an edit script.
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a_lines[i] == b_lines[j] {
            out.push(DiffLine {
                op: "equal".into(),
                text: a_lines[i].to_string(),
            });
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push(DiffLine {
                op: "delete".into(),
                text: a_lines[i].to_string(),
            });
            i += 1;
        } else {
            out.push(DiffLine {
                op: "insert".into(),
                text: b_lines[j].to_string(),
            });
            j += 1;
        }
    }
    while i < n {
        out.push(DiffLine {
            op: "delete".into(),
            text: a_lines[i].to_string(),
        });
        i += 1;
    }
    while j < m {
        out.push(DiffLine {
            op: "insert".into(),
            text: b_lines[j].to_string(),
        });
        j += 1;
    }
    out
}
