//! A small line diff for showing policy changes before they are approved.

use std::fmt::Write as _;

const CONTEXT: usize = 2;
/// Above this many table cells the changed region is shown as fully replaced.
const MAX_CELLS: usize = 4_000_000;

/// Renders the lines that differ between `old` and `new`, prefixed `-` and `+`,
/// with unchanged lines around them prefixed by a space. Returns an empty
/// string if no line differs.
#[must_use]
pub fn render(old: &str, new: &str) -> String {
    let old: Vec<&str> = old.lines().collect();
    let new: Vec<&str> = new.lines().collect();
    let ops = diff(&old, &new);

    let near_change = |i: usize| {
        let from = i.saturating_sub(CONTEXT);
        let to = (i + CONTEXT + 1).min(ops.len());
        ops[from..to].iter().any(|(mark, _)| *mark != ' ')
    };
    let mut out = String::new();
    let mut skipped = false;
    for (i, (mark, line)) in ops.iter().enumerate() {
        if !near_change(i) {
            skipped = true;
            continue;
        }
        if skipped {
            out.push_str("  ...\n");
            skipped = false;
        }
        let _ = writeln!(out, "{mark} {line}");
    }
    if skipped && !out.is_empty() {
        out.push_str("  ...\n");
    }
    out
}

fn diff<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<(char, &'a str)> {
    let head = old.iter().zip(new).take_while(|(a, b)| a == b).count();
    let (o, n) = (&old[head..], &new[head..]);
    let tail = o
        .iter()
        .rev()
        .zip(n.iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let (o, n) = (&o[..o.len() - tail], &n[..n.len() - tail]);

    let mut ops: Vec<(char, &str)> = old[..head].iter().map(|l| (' ', *l)).collect();
    let (mut i, mut j) = (0, 0);
    let width = n.len() + 1;
    if (o.len() + 1).saturating_mul(width) <= MAX_CELLS {
        // lcs[i * width + j]: longest common subsequence of o[i..] and n[j..].
        let mut lcs = vec![0u32; (o.len() + 1) * width];
        for i in (0..o.len()).rev() {
            for j in (0..n.len()).rev() {
                lcs[i * width + j] = if o[i] == n[j] {
                    lcs[(i + 1) * width + j + 1] + 1
                } else {
                    lcs[(i + 1) * width + j].max(lcs[i * width + j + 1])
                };
            }
        }
        while i < o.len() && j < n.len() {
            if o[i] == n[j] {
                ops.push((' ', o[i]));
                i += 1;
                j += 1;
            } else if lcs[(i + 1) * width + j] >= lcs[i * width + j + 1] {
                ops.push(('-', o[i]));
                i += 1;
            } else {
                ops.push(('+', n[j]));
                j += 1;
            }
        }
    }
    ops.extend(o[i..].iter().map(|l| ('-', *l)));
    ops.extend(n[j..].iter().map(|l| ('+', *l)));
    ops.extend(old[old.len() - tail..].iter().map(|l| (' ', *l)));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shows_changes_with_context() {
        let old = "a\nb\nc\nd\ne\nf\ng\nh\n";
        let new = "a\nb\nc\nd\nE\nf\ng\nh\n";
        assert_eq!(
            render(old, new),
            "  ...\n  c\n  d\n- e\n+ E\n  f\n  g\n  ...\n"
        );
        assert_eq!(render(old, old), "");
        assert_eq!(render("", "a\n"), "+ a\n");
        assert_eq!(render("a\n", ""), "- a\n");
        assert_eq!(render("a\nx\nb\n", "a\nb\ny\n"), "  a\n- x\n  b\n+ y\n");
    }

    #[test]
    fn every_line_of_both_sides_is_accounted_for() {
        let sides = ["", "a", "a\nb", "b\na", "a\na\nb", "b\nc\na\nb", "c\nc"];
        for old in sides {
            for new in sides {
                let (o, n): (Vec<_>, Vec<_>) = (old.lines().collect(), new.lines().collect());
                let ops = diff(&o, &n);
                let keep = |skip: char| -> Vec<&str> {
                    ops.iter()
                        .filter(|(m, _)| *m != skip)
                        .map(|(_, l)| *l)
                        .collect()
                };
                assert_eq!(keep('+'), o, "{old:?} -> {new:?}");
                assert_eq!(keep('-'), n, "{old:?} -> {new:?}");
            }
        }
    }

    #[test]
    fn huge_changes_fall_back_to_full_replacement() {
        let old: String = (0..2100).map(|i| format!("o{i}\n")).collect();
        let new: String = (0..2100).map(|i| format!("n{i}\n")).collect();
        assert_eq!(render(&old, &new).lines().count(), 4200);
    }
}
