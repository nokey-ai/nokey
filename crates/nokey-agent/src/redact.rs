//! Removes injected values from what a host sends back, without the timing of
//! the stream telling whether a value has begun.

use std::collections::BTreeMap;

use nokey_exec::Redactor;
use zeroize::Zeroizing;

const LABEL: &[u8] = b"[REDACTED]";

/// Replaces every form of a secret in a stream.
///
/// It always holds back one byte less than the longest form it looks for. A
/// match that begins before the held bytes is therefore complete, so what is
/// released depends only on how much has arrived, never on what it says. Held
/// bytes are released when more arrives or the stream ends, not after a pause.
pub(crate) struct StreamRedactor {
    redactor: Redactor,
    held: Zeroizing<Vec<u8>>,
    /// How many of the held bytes belong to a match that began before them.
    covered: usize,
    /// Whether what was released last was the label of a match that ended there.
    labelled: bool,
}

impl StreamRedactor {
    pub(crate) fn new(secrets: &BTreeMap<String, Zeroizing<String>>) -> Self {
        let plain: BTreeMap<String, &str> = secrets
            .iter()
            .map(|(name, value)| (name.clone(), value.as_str()))
            .collect();
        Self {
            redactor: Redactor::new(&plain),
            held: Zeroizing::new(Vec::new()),
            covered: 0,
            labelled: false,
        }
    }

    pub(crate) fn push(&mut self, data: &[u8]) -> Vec<u8> {
        self.held.extend_from_slice(data);
        let keep = self.redactor.max_pattern_len().saturating_sub(1);
        self.release(self.held.len().saturating_sub(keep))
    }

    pub(crate) fn finish(&mut self) -> Vec<u8> {
        self.release(self.held.len())
    }

    /// Releases the first `end` held bytes.
    fn release(&mut self, end: usize) -> Vec<u8> {
        if end == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(end);
        let mut pos = self.covered;
        let mut labelled = self.labelled;
        for span in self.redactor.covered(&self.held) {
            if span.start >= end {
                break;
            }
            // A match that touches the one before it shares its label.
            if span.start > pos || !labelled {
                out.extend_from_slice(&self.held[pos..span.start]);
                out.extend_from_slice(LABEL);
                labelled = true;
            }
            pos = pos.max(span.end);
        }
        if pos < end {
            out.extend_from_slice(&self.held[pos..end]);
            labelled = false;
        }
        self.labelled = labelled;
        self.covered = pos.saturating_sub(end);
        let rest = Zeroizing::new(self.held.split_off(end));
        self.held = rest;
        out
    }

    /// Redacts a complete value, such as a header's. `None` if it is clean.
    pub(crate) fn whole(&self, data: &[u8]) -> Option<Vec<u8>> {
        let spans = self.redactor.covered(data);
        if spans.is_empty() {
            return None;
        }
        let mut out = Vec::with_capacity(data.len());
        let mut pos = 0;
        for span in spans {
            out.extend_from_slice(&data[pos..span.start]);
            out.extend_from_slice(LABEL);
            pos = span.end;
        }
        out.extend_from_slice(&data[pos..]);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const SECRET: &str = "ghp_0123456789abcdefABCDEF";

    fn redactor() -> StreamRedactor {
        StreamRedactor::new(&BTreeMap::from([(
            "K".to_string(),
            Zeroizing::new(SECRET.to_string()),
        )]))
    }

    fn run(chunks: &[&[u8]]) -> Vec<u8> {
        let mut r = redactor();
        let mut out = Vec::new();
        for chunk in chunks {
            out.extend(r.push(chunk));
        }
        out.extend(r.finish());
        out
    }

    #[test]
    fn redacts_across_chunks() {
        let text = format!("a{SECRET}b{SECRET}{SECRET}c");
        let bytes: Vec<&[u8]> = text.as_bytes().chunks(1).collect();
        assert_eq!(run(&bytes), b"a[REDACTED]b[REDACTED]c");
        assert_eq!(run(&[text.as_bytes()]), b"a[REDACTED]b[REDACTED]c");
        assert_eq!(run(&[SECRET.as_bytes()]), b"[REDACTED]");
        assert_eq!(run(&[]), b"");
        assert_eq!(
            redactor().whole(text.as_bytes()).unwrap(),
            b"a[REDACTED]b[REDACTED]c"
        );
        assert_eq!(redactor().whole(b"clean"), None);
    }

    #[test]
    fn timing_does_not_tell_a_right_guess_from_a_wrong_one() {
        let lengths = |tail: &str| {
            let mut r = redactor();
            let text = format!("{}{tail}", "x".repeat(300));
            text.as_bytes()
                .chunks(7)
                .map(|c| r.push(c).len())
                .collect::<Vec<_>>()
        };
        for n in 1..SECRET.len() {
            assert_eq!(lengths(&SECRET[..n]), lengths(&"y".repeat(n)), "prefix {n}");
        }
    }

    proptest! {
        #[test]
        fn chunking_never_changes_or_leaks(
            parts in prop::collection::vec(prop_oneof!["[a-z]{0,40}", Just(SECRET.to_string()), Just(SECRET[..20].to_string())], 0..8),
            size in 1usize..50,
        ) {
            let text = parts.concat();
            let chunks: Vec<&[u8]> = text.as_bytes().chunks(size).collect();
            let out = run(&chunks);
            prop_assert_eq!(&out, &run(&[text.as_bytes()]));
            prop_assert!(!String::from_utf8(out).unwrap().contains(SECRET));
        }
    }
}
