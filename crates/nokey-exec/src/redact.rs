use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{self, Read};
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use nokey_core::sensitive::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Shortest secret value (in bytes) that receives encoding variants.
///
/// Matches Go `redact.MinRedactableLen`.
pub const MIN_REDACTABLE_LEN: usize = 4;

/// Minimum secret length (in bytes) for offset base64 middle variants.
///
/// Matches Go `redact.minSecretLenForVariants`.
pub const MIN_SECRET_LEN_FOR_VARIANTS: usize = 8;

/// Shortest offset base64 middle form worth matching.
///
/// Matches Go `redact.minBase64MiddleLen`.
pub const MIN_BASE64_MIDDLE_LEN: usize = 8;

const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";

#[derive(Clone, PartialEq, Eq, Hash, Zeroize, ZeroizeOnDrop)]
struct PatternKey(Vec<u8>);

struct Pair {
    pattern: Zeroizing<Vec<u8>>,
    label: Vec<u8>,
}

/// Multi-encoding output redactor backed by an Aho-Corasick matcher.
pub struct Redactor {
    pairs: Vec<Pair>,
    max_len: usize,
    ac: Option<AhoCorasick>,
}

impl Redactor {
    /// Builds a redactor from a map of secret names to secret values.
    ///
    /// Keys are processed in lexicographical order (provided by `BTreeMap`).
    /// Literal secret values claim their labels before any secret's encoding
    /// variants are added.
    #[must_use]
    pub fn new<S: AsRef<str>>(secrets: &BTreeMap<String, S>) -> Self {
        let mut replacements: HashMap<PatternKey, String> = HashMap::new();

        // Literals first: a secret's own value takes its label even when it
        // happens to equal some other secret's encoding.
        for (key, value_ref) in secrets {
            let value = value_ref.as_ref();
            if value.is_empty() {
                continue;
            }
            let pat = PatternKey(value.as_bytes().to_vec());
            replacements
                .entry(pat)
                .or_insert_with(|| format!("[REDACTED:{key}]"));
        }

        // Encoding variants for secrets >= MIN_REDACTABLE_LEN.
        for (key, value_ref) in secrets {
            let value = value_ref.as_ref();
            if value.len() < MIN_REDACTABLE_LEN {
                continue;
            }
            let label = format!("[REDACTED:{key}]");
            for variant in encoding_variants(value) {
                let pat = PatternKey(variant.to_vec());
                replacements.entry(pat).or_insert_with(|| label.clone());
            }
        }

        let mut pairs: Vec<Pair> = replacements
            .into_iter()
            .map(|(mut pat, label)| Pair {
                pattern: Zeroizing::new(std::mem::take(&mut pat.0)),
                label: label.into_bytes(),
            })
            .collect();

        // Longest first; break length ties lexicographically.
        pairs.sort_by(|a, b| {
            b.pattern
                .len()
                .cmp(&a.pattern.len())
                .then_with(|| a.pattern.as_slice().cmp(b.pattern.as_slice()))
        });

        let max_len = pairs.first().map_or(0, |p| p.pattern.len());
        let total_pattern_bytes: usize = pairs.iter().map(|p| p.pattern.len()).sum();
        let ac = if pairs.is_empty() {
            None
        } else if total_pattern_bytes <= 4096 {
            Some(
                AhoCorasick::builder()
                    .match_kind(MatchKind::Standard)
                    .build(pairs.iter().map(|p| p.pattern.as_slice()))
                    .expect("aho-corasick matcher builds for non-empty patterns"),
            )
        } else {
            // Avoid DFA O(states * fail_depth * alphabet) build blowup on large
            // periodic patterns; ContiguousNFA (or NoncontiguousNFA) builds in O(sum(|p|)).
            let built = AhoCorasick::builder()
                .match_kind(MatchKind::Standard)
                .kind(Some(AhoCorasickKind::ContiguousNFA))
                .build(pairs.iter().map(|p| p.pattern.as_slice()))
                .or_else(|_| {
                    AhoCorasick::builder()
                        .match_kind(MatchKind::Standard)
                        .kind(Some(AhoCorasickKind::NoncontiguousNFA))
                        .build(pairs.iter().map(|p| p.pattern.as_slice()))
                })
                .expect("aho-corasick NFA matcher builds for non-empty patterns");
            Some(built)
        };

        Self { pairs, max_len, ac }
    }

    /// Replaces all matched secret forms in `data` with `[REDACTED:<KEY>]`.
    ///
    /// Always returns an owned `Vec<u8>` that never aliases `data`.
    #[must_use]
    pub fn redact_slice(&self, data: &[u8]) -> Vec<u8> {
        let (out, _) = self.redact_slice_with_last_end(data);
        out
    }

    fn redact_slice_with_last_end(&self, data: &[u8]) -> (Vec<u8>, usize) {
        let Some(ac) = &self.ac else {
            return (data.to_vec(), 0);
        };
        if !ac.is_match(data) {
            return (data.to_vec(), 0);
        }

        let mut candidates: Vec<(usize, usize, usize)> = ac
            .find_overlapping_iter(data)
            .map(|mat| (mat.pattern().as_usize(), mat.start(), mat.end()))
            .collect();
        // Order by (pattern_idx ASC, start ASC): longest pattern first,
        // lexicographical tie-break, then earliest start.
        candidates.sort_unstable();

        // Greedily accept non-overlapping spans using O(log K) interval checks.
        // Keyed by `start` -> `(end, pat_idx)` so accepted spans are already
        // ordered by `start ASC`.
        let mut accepted: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
        for (pat_idx, start, end) in candidates {
            let overlaps_prev = accepted
                .range(..=start)
                .next_back()
                .is_some_and(|(_, &(a_end, _))| a_end > start);
            if overlaps_prev {
                continue;
            }
            let overlaps_next = accepted
                .range(start..)
                .next()
                .is_some_and(|(&a_start, _)| a_start < end);
            if overlaps_next {
                continue;
            }
            accepted.insert(start, (end, pat_idx));
        }

        let mut out = Vec::with_capacity(data.len());
        let mut last = 0;
        for (start, (end, pat_idx)) in accepted {
            out.extend_from_slice(&data[last..start]);
            out.extend_from_slice(&self.pairs[pat_idx].label);
            last = end;
        }
        out.extend_from_slice(&data[last..]);
        (out, last)
    }

    /// Returns the parts of `data` that belong to any match, merged and in order.
    #[must_use]
    pub fn covered(&self, data: &[u8]) -> Vec<std::ops::Range<usize>> {
        let Some(ac) = &self.ac else {
            return Vec::new();
        };
        let mut spans: Vec<_> = ac.find_overlapping_iter(data).map(|m| m.range()).collect();
        spans.sort_unstable_by_key(|s| s.start);
        let mut merged: Vec<std::ops::Range<usize>> = Vec::new();
        for span in spans {
            match merged.last_mut() {
                Some(last) if span.start <= last.end => last.end = last.end.max(span.end),
                _ => merged.push(span),
            }
        }
        merged
    }

    /// Length in bytes of the longest match pattern, or `0` if empty.
    #[must_use]
    pub fn max_pattern_len(&self) -> usize {
        self.max_len
    }

    /// Number of distinct match patterns held by the redactor.
    #[must_use]
    pub fn pattern_count(&self) -> usize {
        self.pairs.len()
    }

    /// Zeroizes and clears all stored secret patterns.
    pub fn clear(&mut self) {
        self.ac = None;
        for pair in &mut self.pairs {
            pair.pattern.zeroize();
        }
        self.pairs.clear();
        self.max_len = 0;
    }

    /// Reports how many trailing bytes of `data` must be withheld because
    /// they could be the proper prefix of a pattern completed by the next read.
    ///
    /// Returns `0` whenever the tail cannot begin any pattern (preserving
    /// immediate flushing for interactive prompts such as `"Continue? [y/N]: "`).
    #[must_use]
    pub fn pending_len(&self, data: &[u8]) -> usize {
        let Some(&last_byte) = data.last() else {
            return 0;
        };
        let mut n = self.max_len.saturating_sub(1).min(data.len());
        while n > 0 {
            let suffix = &data[data.len() - n..];
            let first_byte = suffix[0];
            for p in &self.pairs {
                if p.pattern.len() > n
                    && p.pattern[0] == first_byte
                    && p.pattern[n - 1] == last_byte
                    && p.pattern.starts_with(suffix)
                {
                    return n;
                }
            }
            n -= 1;
        }
        0
    }

    /// Returns `(split, exact)`, where `data[..split]` can be safely redacted
    /// now without any pattern straddling `split`.
    #[must_use]
    pub fn safe_split(&self, data: &[u8]) -> (usize, bool) {
        let mut split = data.len() - self.pending_len(data);
        let floor = data.len().saturating_sub(2 * self.max_len);

        loop {
            let mut moved = false;
            for p in &self.pairs {
                let start = split.saturating_sub(p.pattern.len().saturating_sub(1));
                if let Some(new_split) = (start..split).find(|&i| data[i..].starts_with(&p.pattern))
                {
                    split = new_split;
                    moved = true;
                }
            }
            if split < floor {
                return (self.bounded_split(data, floor), false);
            }
            if !moved {
                break;
            }
        }

        (split, true)
    }

    fn bounded_split(&self, data: &[u8], floor: usize) -> usize {
        let mut c = data.len().saturating_sub(self.max_len);
        while c >= floor && c > 0 {
            let (head, last_match_end) = self.redact_slice_with_last_end(&data[..c]);
            for p in &self.pairs {
                if head.ends_with(&p.label) {
                    return c;
                }
            }
            if last_match_end == 0 || last_match_end < floor {
                break;
            }
            c = if last_match_end < c {
                last_match_end
            } else {
                c - 1
            };
        }
        floor
    }
}

impl Drop for Redactor {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Replaces all secret values (and encoding variants) in `data` with `[REDACTED:<KEY>]`.
#[must_use]
pub fn redact_bytes<S: AsRef<str>>(data: &[u8], secrets: &BTreeMap<String, S>) -> Vec<u8> {
    let mut redactor = Redactor::new(secrets);
    let out = redactor.redact_slice(data);
    redactor.clear();
    out
}

/// Streaming `Read` adapter that redacts secrets across chunk boundaries using
/// minimal prefix holdback.
pub struct RedactingReader<R: Read> {
    reader: R,
    redactor: Arc<Redactor>,
    out: Zeroizing<Vec<u8>>,
    out_pos: usize,
    hold: Zeroizing<Vec<u8>>,
    read_buf: Zeroizing<Vec<u8>>,
    inexact: bool,
    done: bool,
    err: Option<io::Error>,
}

impl<R: Read> RedactingReader<R> {
    /// Wraps `reader` so all bytes read are redacted via `redactor`.
    pub fn new(reader: R, redactor: impl Into<Arc<Redactor>>) -> Self {
        Self {
            reader,
            redactor: redactor.into(),
            out: Zeroizing::new(Vec::new()),
            out_pos: 0,
            hold: Zeroizing::new(Vec::new()),
            read_buf: Zeroizing::new(Vec::new()),
            inexact: false,
            done: false,
            err: None,
        }
    }

    /// Returns `true` if a bounded holdback cut was taken due to chained
    /// overlapping matches longer than `2 * max_pattern_len`.
    #[must_use]
    pub fn inexact(&self) -> bool {
        self.inexact
    }

    /// Returns the number of currently held raw tail bytes.
    #[must_use]
    pub fn hold_len(&self) -> usize {
        self.hold.len()
    }

    /// Zeroizes all internal buffers holding in-flight or withheld bytes.
    pub fn clear(&mut self) {
        self.out.zeroize();
        self.out_pos = 0;
        self.hold.zeroize();
        self.read_buf.zeroize();
    }
}

impl<R: Read> Drop for RedactingReader<R> {
    fn drop(&mut self) {
        self.clear();
    }
}

impl<R: Read> Read for RedactingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.out_pos < self.out.len() {
                let available = &self.out[self.out_pos..];
                let n = available.len().min(buf.len());
                buf[..n].copy_from_slice(&available[..n]);
                self.out_pos += n;
                if self.out_pos >= self.out.len() {
                    self.out.zeroize();
                    self.out_pos = 0;
                }
                return Ok(n);
            }

            if self.done {
                if !self.hold.is_empty() {
                    let redacted = self.redactor.redact_slice(&self.hold);
                    self.hold.zeroize();
                    self.out = Zeroizing::new(redacted);
                    self.out_pos = 0;
                    continue;
                }
                return match self.err.take() {
                    Some(e) => Err(e),
                    None => Ok(0),
                };
            }

            if buf.is_empty() {
                return Ok(0);
            }

            if self.read_buf.len() < buf.len() {
                self.read_buf.resize(buf.len(), 0);
            }

            match self.reader.read(&mut self.read_buf[..buf.len()]) {
                Ok(0) => {
                    self.done = true;
                }
                Ok(n_read) => {
                    let mut combined = if self.hold.is_empty() {
                        Zeroizing::new(self.read_buf[..n_read].to_vec())
                    } else {
                        let mut v = Zeroizing::new(Vec::with_capacity(self.hold.len() + n_read));
                        v.extend_from_slice(&self.hold);
                        v.extend_from_slice(&self.read_buf[..n_read]);
                        v
                    };
                    self.read_buf[..n_read].zeroize();

                    let (split, exact) = self.redactor.safe_split(&combined);
                    if !exact {
                        self.inexact = true;
                    }

                    self.out = Zeroizing::new(self.redactor.redact_slice(&combined[..split]));
                    self.out_pos = 0;
                    self.hold = Zeroizing::new(combined[split..].to_vec());
                    combined.zeroize();
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.done = true;
                    self.err = Some(e);
                }
            }
        }
    }
}

/// Generates deduplicated encoding variants of `value`. The first twelve kinds
/// are in the order of Go's `redact.go`.
#[must_use]
pub fn encoding_variants(value: &str) -> Vec<Zeroizing<Vec<u8>>> {
    let raw = value.as_bytes();
    let mut seen: HashSet<PatternKey> = HashSet::new();
    seen.insert(PatternKey(raw.to_vec()));
    let mut out = Vec::new();

    let mut add = |candidate: Zeroizing<Vec<u8>>| {
        if candidate.is_empty() {
            return;
        }
        let key = PatternKey(candidate.to_vec());
        if !seen.contains(&key) {
            seen.insert(key);
            out.push(candidate);
        }
    };

    // 1. Reverse bytes
    let mut reversed = Zeroizing::new(raw.to_vec());
    reversed.reverse();
    add(reversed);

    // 2-5. Whole-value base64 variants
    add(encode_base64(&STANDARD, raw));
    add(encode_base64(&URL_SAFE, raw));
    add(encode_base64(&STANDARD_NO_PAD, raw));
    add(encode_base64(&URL_SAFE_NO_PAD, raw));

    // 6. Offset base64 middles
    if raw.len() >= MIN_SECRET_LEN_FOR_VARIANTS {
        let engines: [&base64::engine::GeneralPurpose; 4] =
            [&STANDARD, &URL_SAFE, &STANDARD_NO_PAD, &URL_SAFE_NO_PAD];
        for engine in engines {
            for offset in 0..3 {
                add(base64_middle(engine, raw, offset));
            }
        }
    }

    // 7-8. URL escapes
    add(url_query_escape(raw));
    add(url_path_escape(raw));

    // 9-10. JSON escapes
    add(json_escape(value, true));
    add(json_escape(value, false));

    // 11-12. Hex lower & upper
    let hex_lower = Zeroizing::new(hex::encode(raw).into_bytes());
    let mut hex_upper = hex_lower.clone();
    hex_upper.make_ascii_uppercase();
    add(hex_lower);
    add(hex_upper);

    // 13-14. Percent escapes with lowercase digits, as some clients write them
    for mut escaped in [url_query_escape(raw), url_path_escape(raw)] {
        for at in 0..escaped.len() {
            if escaped[at] == b'%' {
                escaped[at + 1..at + 3].make_ascii_lowercase();
            }
        }
        add(escaped);
    }

    // 15-16. JSON with an escaped slash, as PHP writes it
    for escape_html in [true, false] {
        add(replace_bytes(
            &json_escape(value, escape_html),
            &[(b'/', "\\/")],
        ));
    }

    // 17-18. HTML, with the two common forms of a single quote
    for quote in ["&#39;", "&#x27;"] {
        let entities = [
            (b'&', "&amp;"),
            (b'<', "&lt;"),
            (b'>', "&gt;"),
            (b'"', "&quot;"),
            (b'\'', quote),
        ];
        add(replace_bytes(raw, &entities));
    }

    out
}

fn encode_base64(engine: &base64::engine::GeneralPurpose, raw: &[u8]) -> Zeroizing<Vec<u8>> {
    let encoded = Zeroizing::new(engine.encode(raw));
    Zeroizing::new(encoded.as_bytes().to_vec())
}

fn replace_bytes(text: &[u8], with: &[(u8, &str)]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() * 6));
    for byte in text {
        match with.iter().find(|(from, _)| from == byte) {
            Some((_, to)) => out.extend_from_slice(to.as_bytes()),
            None => out.push(*byte),
        }
    }
    out
}

/// Computes the middle base64 characters that depend solely on `raw` when `raw`
/// begins `offset` bytes into a 3-byte base64 quantum.
fn base64_middle(
    engine: &base64::engine::GeneralPurpose,
    raw: &[u8],
    offset: usize,
) -> Zeroizing<Vec<u8>> {
    let start = (8 * offset).div_ceil(6);
    let end = 8 * (offset + raw.len()) / 6;

    let mut buf = Zeroizing::new(vec![0u8; offset + raw.len() + 2]);
    buf[offset..offset + raw.len()].copy_from_slice(raw);
    let encoded = Zeroizing::new(engine.encode(&*buf));
    Zeroizing::new(encoded.as_bytes()[start..end].to_vec())
}

/// Matches Go `net/url.QueryEscape`.
fn url_query_escape(raw: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(raw.len()));
    for &b in raw {
        if is_url_unreserved(b) {
            out.push(b);
        } else if b == b' ' {
            out.push(b'+');
        } else {
            out.push(b'%');
            out.push(UPPER_HEX[(b >> 4) as usize]);
            out.push(UPPER_HEX[(b & 0x0f) as usize]);
        }
    }
    out
}

/// Matches Go `net/url.PathEscape`.
fn url_path_escape(raw: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(raw.len()));
    for &b in raw {
        if is_url_unreserved(b) || matches!(b, b'$' | b'&' | b'+' | b':' | b'=' | b'@') {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(UPPER_HEX[(b >> 4) as usize]);
            out.push(UPPER_HEX[(b & 0x0f) as usize]);
        }
    }
    out
}

fn is_url_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

/// Matches Go `encoding/json` string escaping (without surrounding quotes).
fn json_escape(value: &str, escape_html: bool) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(String::with_capacity(value.len()));
    for chunk in value.as_bytes().utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\u{0008}' => out.push_str("\\b"),
                '\u{000c}' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '<' if escape_html => out.push_str("\\u003c"),
                '>' if escape_html => out.push_str("\\u003e"),
                '&' if escape_html => out.push_str("\\u0026"),
                '\u{2028}' => out.push_str("\\u2028"),
                '\u{2029}' => out.push_str("\\u2029"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(out, "\\u{:04x}", c as u32);
                }
                c => out.push(c),
            }
        }
        if !chunk.invalid().is_empty() {
            out.push_str("\\ufffd");
        }
    }
    Zeroizing::new(out.as_bytes().to_vec())
}
