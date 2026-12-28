//! Small line diff for showing planned file changes (files here are a few dozen lines).

/// Unified-style diff with 2 lines of context; empty string when nothing differs.
#[expect(clippy::many_single_char_names, reason = "short-lived local names")]
pub fn unified(path: &str, old: &str, new: &str) -> String {
    if old == new {
        return String::new();
    }
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    // LCS table.
    let (n, m) = (a.len(), b.len());
    let mut t = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            t[i][j] = if a[i] == b[j] { t[i + 1][j + 1] + 1 } else { t[i + 1][j].max(t[i][j + 1]) };
        }
    }
    let mut ops: Vec<(char, &str)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            ops.push((' ', a[i]));
            i += 1;
            j += 1;
        } else if t[i + 1][j] >= t[i][j + 1] {
            ops.push(('-', a[i]));
            i += 1;
        } else {
            ops.push(('+', b[j]));
            j += 1;
        }
    }
    ops.extend(a[i..].iter().map(|l| ('-', *l)));
    ops.extend(b[j..].iter().map(|l| ('+', *l)));
    let keep: Vec<bool> = (0..ops.len())
        .map(|k| {
            let lo = k.saturating_sub(2);
            let hi = (k + 2).min(ops.len() - 1);
            ops[lo..=hi].iter().any(|(c, _)| *c != ' ')
        })
        .collect();
    let mut out = format!("--- {path}\n+++ {path}\n");
    let mut gap = false;
    for (k, (c, l)) in ops.iter().enumerate() {
        if keep[k] {
            if gap {
                out.push_str("@@\n");
                gap = false;
            }
            out.push(*c);
            out.push(' ');
            out.push_str(l);
            out.push('\n');
        } else {
            gap = true;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_is_empty() {
        assert_eq!(unified("f", "a\nb\n", "a\nb\n"), "");
    }

    #[test]
    fn new_file_and_insert() {
        let d = unified("f", "", "x\ny\n");
        assert!(d.contains("+ x\n+ y\n"));
        let d = unified("f", "a\nb\nc\n", "a\nNEW\nb\nc\n");
        assert!(
            d.contains("+ NEW") && d.contains("  a") && !d.lines().any(|l| l.starts_with("- "))
        );
    }

    #[test]
    fn removal() {
        let d = unified("f", "a\nb\nc\n", "a\nc\n");
        assert!(d.contains("- b"));
    }
}
