use std::collections::BTreeMap;
use std::io::{self, Read};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use nokey_core::sensitive::Zeroizing;
use nokey_exec::redact::encoding_variants;
use nokey_exec::{
    MIN_BASE64_MIDDLE_LEN, MIN_REDACTABLE_LEN, MIN_SECRET_LEN_FOR_VARIANTS, RedactingReader,
    Redactor, redact_bytes,
};

struct ChunkReader {
    chunks: Vec<Vec<u8>>,
    idx: usize,
    offset: usize,
}

impl ChunkReader {
    fn new(chunks: Vec<Vec<u8>>) -> Self {
        Self {
            chunks,
            idx: 0,
            offset: 0,
        }
    }
}

impl Read for ChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.idx < self.chunks.len() {
            let chunk = &self.chunks[self.idx];
            if self.offset < chunk.len() {
                let n = (chunk.len() - self.offset).min(buf.len());
                buf[..n].copy_from_slice(&chunk[self.offset..self.offset + n]);
                self.offset += n;
                if self.offset >= chunk.len() {
                    self.idx += 1;
                    self.offset = 0;
                }
                return Ok(n);
            }
            self.idx += 1;
            self.offset = 0;
        }
        Ok(0)
    }
}

struct ErrorTailReader {
    chunks: Vec<Vec<u8>>,
    idx: usize,
    err_kind: io::ErrorKind,
    err_msg: &'static str,
    err_sent: bool,
}

impl Read for ErrorTailReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.idx < self.chunks.len() {
            let chunk = &self.chunks[self.idx];
            let n = chunk.len().min(buf.len());
            buf[..n].copy_from_slice(&chunk[..n]);
            self.idx += 1;
            return Ok(n);
        }
        if !self.err_sent {
            self.err_sent = true;
            return Err(io::Error::new(self.err_kind, self.err_msg));
        }
        Ok(0)
    }
}

fn map_from(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn redact_bytes_basic_cases() {
    assert_eq!(
        String::from_utf8(redact_bytes(
            b"my token is sk-abc123",
            &map_from(&[("API_KEY", "sk-abc123")]),
        ))
        .unwrap(),
        "my token is [REDACTED:API_KEY]"
    );

    assert_eq!(
        String::from_utf8(redact_bytes(
            b"host=db.example.com pass=hunter2",
            &map_from(&[("DB_HOST", "db.example.com"), ("DB_PASS", "hunter2")]),
        ))
        .unwrap(),
        "host=[REDACTED:DB_HOST] pass=[REDACTED:DB_PASS]"
    );

    assert_eq!(
        redact_bytes(b"nothing to redact", &BTreeMap::<String, String>::new()),
        b"nothing to redact"
    );

    assert_eq!(
        String::from_utf8(redact_bytes(
            b"keep this text",
            &map_from(&[("EMPTY", ""), ("NONEMPTY", "this text")]),
        ))
        .unwrap(),
        "keep [REDACTED:NONEMPTY]"
    );

    assert_eq!(
        String::from_utf8(redact_bytes(b"tok tok tok", &map_from(&[("TOKEN", "tok")]),)).unwrap(),
        "[REDACTED:TOKEN] [REDACTED:TOKEN] [REDACTED:TOKEN]"
    );

    assert_eq!(
        String::from_utf8(redact_bytes(
            b"the value is supersecretvalue",
            &map_from(&[("FULL", "supersecretvalue"), ("SHORT", "secret")]),
        ))
        .unwrap(),
        "the value is [REDACTED:FULL]"
    );
}

#[test]
fn accepts_zeroizing_string_map() {
    let mut secrets: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    secrets.insert(
        "API_KEY".to_string(),
        Zeroizing::new("zeroized-secret-12345".to_string()),
    );
    let out = redact_bytes(b"token=zeroized-secret-12345", &secrets);
    assert_eq!(out, b"token=[REDACTED:API_KEY]");
}

#[test]
fn min_redactable_len_controls_variants() {
    assert_eq!(MIN_REDACTABLE_LEN, 4);
    let short_b64 = STANDARD.encode(b"abc");
    let input = format!("raw=abc b64={short_b64}");
    let got =
        String::from_utf8(redact_bytes(input.as_bytes(), &map_from(&[("S", "abc")]))).unwrap();
    assert_eq!(got, format!("raw=[REDACTED:S] b64={short_b64}"));
    assert_eq!(Redactor::new(&map_from(&[("S", "abc")])).pattern_count(), 1);

    let ok_b64 = STANDARD.encode(b"short");
    let input2 = format!("raw=short b64={ok_b64}");
    let got2 = String::from_utf8(redact_bytes(
        input2.as_bytes(),
        &map_from(&[("S", "short")]),
    ))
    .unwrap();
    assert_eq!(got2, "raw=[REDACTED:S] b64=[REDACTED:S]");
}

#[test]
fn literal_claims_own_label_before_other_variants() {
    // Secret A's hex encoding equals Secret B's literal value.
    // B's literal must keep [REDACTED:B] because literals are inserted first.
    let a_val = "abcd";
    let a_hex = hex::encode(a_val);
    let secrets = map_from(&[("A", a_val), ("B", &a_hex)]);
    let got = String::from_utf8(redact_bytes(a_hex.as_bytes(), &secrets)).unwrap();
    assert_eq!(got, "[REDACTED:B]");
}

#[test]
fn encoded_variants_all_redacted() {
    let secret = "my-super-secret-api-key-12345";
    let secrets = map_from(&[("KEY", secret)]);
    let raw = secret.as_bytes();
    let reversed: String = secret.chars().rev().collect();
    let hex_lower = hex::encode(raw);
    let hex_upper = hex_lower.to_ascii_uppercase();

    let cases = [
        ("literal", secret.to_string()),
        ("reversed", reversed),
        ("base64-std", STANDARD.encode(raw)),
        ("base64-url", URL_SAFE.encode(raw)),
        ("base64-raw-std", STANDARD_NO_PAD.encode(raw)),
        ("base64-raw-url", URL_SAFE_NO_PAD.encode(raw)),
        ("hex-lower", hex_lower),
        ("hex-upper", hex_upper),
    ];

    for (name, encoded) in cases {
        let input = format!("prefix {encoded} suffix");
        let got = String::from_utf8(redact_bytes(input.as_bytes(), &secrets)).unwrap();
        assert_eq!(got, "prefix [REDACTED:KEY] suffix", "variant {name}");
    }
}

#[test]
fn url_and_json_escape_variants() {
    let secret = "p@ss word/<&>\"quoted\"\\x\n\t\x01";
    let secrets = map_from(&[("PW", secret)]);

    // Go url.QueryEscape: space -> '+', A-Za-z0-9-_.~ unescaped, others %XX
    let query_escaped = "p%40ss+word%2F%3C%26%3E%22quoted%22%5Cx%0A%09%01";
    // Go url.PathEscape: A-Za-z0-9-_.~$&+:=@ unescaped, space -> %20, '/', '?', ';', ',' escaped
    let path_escaped = "p@ss%20word%2F%3C&%3E%22quoted%22%5Cx%0A%09%01";
    // Go encoding/json EscapeHTML(true)
    let json_html = r#"p@ss word/\u003c\u0026\u003e\"quoted\"\\x\n\t\u0001"#;
    // Go encoding/json EscapeHTML(false)
    let json_no_html = r#"p@ss word/<&>\"quoted\"\\x\n\t\u0001"#;

    for (name, encoded) in [
        ("query", query_escaped),
        ("path", path_escaped),
        ("json-html", json_html),
        ("json-no-html", json_no_html),
    ] {
        let payload = format!(r#"{{"x":"{encoded}"}}"#);
        let got = String::from_utf8(redact_bytes(payload.as_bytes(), &secrets)).unwrap();
        assert_eq!(got, r#"{"x":"[REDACTED:PW]"}"#, "failed for {name}");
    }
}

#[test]
fn basic_auth_offset_base64() {
    let secret = "hunter2-correct-horse";
    let secrets = map_from(&[("PASS", secret)]);

    // "user:" (5 bytes -> offset 2), "admin:" (6 bytes -> offset 0), "deploy:" (7 bytes -> offset 1)
    for user in ["user", "admin", "deploy"] {
        let creds = STANDARD.encode(format!("{user}:{secret}"));
        let line = format!("> Authorization: Basic {creds}\r\n");
        let got = String::from_utf8(redact_bytes(line.as_bytes(), &secrets)).unwrap();
        let (before, after) = got
            .split_once("[REDACTED:PASS]")
            .unwrap_or_else(|| panic!("password not redacted for {user}: {got:?}"));
        let before = before.strip_prefix("> Authorization: Basic ").unwrap();
        let after = after.strip_suffix("\r\n").unwrap();
        let max_before = (user.len() + 1) * 8 / 6 + 1;
        assert!(
            before.len() <= max_before,
            "user={user}: {} chars before label, want <= {max_before}: {got:?}",
            before.len()
        );
        assert!(
            after.len() <= 3,
            "user={user}: {} chars after label, want <= 3: {got:?}",
            after.len()
        );
    }
}

#[test]
fn base64_middles_respect_minimum_lengths() {
    let short_val = "s".repeat(MIN_SECRET_LEN_FOR_VARIANTS - 1);
    let variants = encoding_variants(&short_val);
    let whole_b64 = STANDARD.encode(short_val.as_bytes());
    // Middle for offset 1 of 7 bytes would start at 2 and end at 10 (len 8),
    // verify no offset middle (other than whole_b64) is produced below MIN_SECRET_LEN_FOR_VARIANTS.
    assert!(!variants.is_empty());
    assert!(
        variants
            .iter()
            .any(|v| v.as_slice() == whole_b64.as_bytes())
    );

    let min_val = "s".repeat(MIN_SECRET_LEN_FOR_VARIANTS);
    for v in encoding_variants(&min_val) {
        assert!(
            v.len() >= MIN_BASE64_MIDDLE_LEN,
            "variant {:?} shorter than {MIN_BASE64_MIDDLE_LEN}",
            String::from_utf8_lossy(&v)
        );
    }
}

#[test]
fn unrelated_base64_is_untouched() {
    let secrets = map_from(&[("PASS", "hunter2-correct-horse")]);
    for plain in [
        "user:hunter2",
        "hunter3-correct-horse",
        "nothing secret in here at all",
    ] {
        let data = STANDARD.encode(plain.as_bytes());
        let got = redact_bytes(data.as_bytes(), &secrets);
        assert_eq!(got, data.as_bytes(), "changed unrelated base64 of {plain}");
    }
}

#[test]
fn redact_slice_does_not_alias_input() {
    let mut data = b"nothing secret here".to_vec();
    let got = redact_bytes(&data, &map_from(&[("KEY", "sk-live-0123456789abcdef")]));
    data.fill(0);
    assert_eq!(got, b"nothing secret here");
}

#[test]
fn redacting_reader_basic_and_overflow_and_eof() {
    let r = Redactor::new(&map_from(&[("K", "x")]));
    let mut reader = RedactingReader::new(&b"x"[..], r);
    let mut small = [0u8; 5];
    let n1 = reader.read(&mut small).unwrap();
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).unwrap();
    let mut full = small[..n1].to_vec();
    full.extend_from_slice(&rest);
    assert_eq!(full, b"[REDACTED:K]");

    let mut eof_reader =
        RedactingReader::new(&b""[..], Redactor::new(&BTreeMap::<String, String>::new()));
    let mut buf = [0u8; 64];
    assert_eq!(eof_reader.read(&mut buf).unwrap(), 0);
}

#[test]
fn streaming_split_at_every_offset_and_byte_by_byte() {
    let secret = "sk-live-0123456789abcdef";
    let secrets = map_from(&[("API_KEY", secret)]);
    let full = format!("prefix {secret} suffix");

    for split in 1..full.len() {
        let chunks = vec![
            full.as_bytes()[..split].to_vec(),
            full.as_bytes()[split..].to_vec(),
        ];
        let mut reader = RedactingReader::new(ChunkReader::new(chunks), Redactor::new(&secrets));
        let mut got = Vec::new();
        reader.read_to_end(&mut got).unwrap();
        assert_eq!(
            String::from_utf8(got).unwrap(),
            "prefix [REDACTED:API_KEY] suffix",
            "split at {split}"
        );
    }

    // Byte-by-byte
    let pw = "hunter2-hunter2-hunter2";
    let full_pw = format!("log: {pw}\n");
    let chunks: Vec<Vec<u8>> = full_pw.as_bytes().iter().map(|&b| vec![b]).collect();
    let mut reader = RedactingReader::new(
        ChunkReader::new(chunks),
        Redactor::new(&map_from(&[("PW", pw)])),
    );
    let mut got = Vec::new();
    reader.read_to_end(&mut got).unwrap();
    assert_eq!(got, b"log: [REDACTED:PW]\n");
}

#[test]
fn streaming_encoded_variants_split_across_reads() {
    let secret = "correct-horse-battery-staple";
    let secrets = map_from(&[("TOKEN", secret)]);
    let hex_lower = hex::encode(secret.as_bytes());
    let hex_upper = hex_lower.to_ascii_uppercase();

    for encoded in [
        STANDARD.encode(secret.as_bytes()),
        URL_SAFE.encode(secret.as_bytes()),
        hex_lower,
        hex_upper,
    ] {
        let full = format!("body={encoded}&x=1");
        for split in 1..full.len() {
            let chunks = vec![
                full.as_bytes()[..split].to_vec(),
                full.as_bytes()[split..].to_vec(),
            ];
            let mut reader =
                RedactingReader::new(ChunkReader::new(chunks), Redactor::new(&secrets));
            let mut got = Vec::new();
            reader.read_to_end(&mut got).unwrap();
            assert_eq!(
                String::from_utf8(got).unwrap(),
                "body=[REDACTED:TOKEN]&x=1",
                "leaked at split {split}"
            );
        }
    }
}

#[test]
fn does_not_withhold_interactive_prompt() {
    let secrets = map_from(&[("API_KEY", "sk-live-0123456789abcdef")]);
    let prompt = b"Continue? [y/N]: ";
    let mut reader = RedactingReader::new(
        ChunkReader::new(vec![prompt.to_vec()]),
        Redactor::new(&secrets),
    );
    let mut buf = [0u8; 256];
    let n = reader.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], prompt);
    assert_eq!(reader.hold_len(), 0);
}

#[test]
fn pending_len_withholds_only_proper_prefix() {
    let secret = "sk-live-0123456789abcdef";
    let r = Redactor::new(&map_from(&[("API_KEY", secret)]));
    assert_eq!(r.pending_len(b"nothing to see here"), 0);
    assert_eq!(r.pending_len(b"token: sk-live-01"), "sk-live-01".len());
    // Trailing 'f' opens the reversed form.
    let done = format!("done {secret}");
    assert_eq!(r.pending_len(done.as_bytes()), 1);
}

#[test]
fn redactor_and_reader_clear() {
    let mut r = Redactor::new(&map_from(&[("KEY", "longersecretvalue")]));
    assert!(r.pattern_count() > 0);
    assert!(r.max_pattern_len() > 0);
    r.clear();
    assert_eq!(r.pattern_count(), 0);
    assert_eq!(r.max_pattern_len(), 0);

    let r2 = Redactor::new(&map_from(&[("API_KEY", "sk-live-0123456789abcdef")]));
    let mut reader = RedactingReader::new(
        ChunkReader::new(vec![
            b"partial sk-live-01".to_vec(),
            b"23456789abcdef".to_vec(),
        ]),
        r2,
    );
    let mut buf = [0u8; 32];
    let n = reader.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"partial ");
    assert_eq!(reader.hold_len(), "sk-live-01".len());
    reader.clear();
    assert_eq!(reader.hold_len(), 0);
}

#[test]
fn streaming_matches_redact_bytes_across_random_splits() {
    let cases = [
        (
            b"prefix sk-live-0123456789abcdef suffix".to_vec(),
            "sk-live-0123456789abcdef",
            "",
        ),
        (b"xabcdy".to_vec(), "abcd", "xab"),
        (
            format!(
                "Authorization: Basic {}",
                STANDARD.encode(b"user:hunter2-hunter2")
            )
            .into_bytes(),
            "hunter2-hunter2",
            "user",
        ),
        (
            format!("{}\n", STANDARD.encode(b"correct-horse-battery-staple")).into_bytes(),
            "correct-horse-battery-staple",
            "",
        ),
    ];

    for (data, s1, s2) in cases {
        let secrets = map_from(&[("A", s1), ("B", s2)]);
        let want = redact_bytes(&data, &secrets);
        for chunk_size in [1usize, 2, 3, 5, 7, 13] {
            let chunks: Vec<Vec<u8>> = data.chunks(chunk_size).map(|c| c.to_vec()).collect();
            let mut reader =
                RedactingReader::new(ChunkReader::new(chunks), Redactor::new(&secrets));
            let mut got = Vec::new();
            reader.read_to_end(&mut got).unwrap();
            assert!(!reader.inexact());
            assert_eq!(got, want, "chunk_size={chunk_size}");
        }
    }
}

#[test]
fn periodic_secret_bounded_holdback_and_inexact_flag() {
    let secrets = map_from(&[("A", &"a".repeat(12))]);
    let data = vec![b'a'; 128 * 1024];
    let chunks: Vec<Vec<u8>> = data.chunks(4096).map(|c| c.to_vec()).collect();
    let r = Redactor::new(&secrets);
    let limit = 2 * r.max_pattern_len();

    let mut reader = RedactingReader::new(ChunkReader::new(chunks), r);
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    let mut reads = 0usize;
    loop {
        let n = reader.read(&mut buf).unwrap();
        reads += 1;
        if got.is_empty() && reads > 2 {
            panic!("first output delayed past 2 reads");
        }
        assert!(
            reader.hold_len() <= limit,
            "holdback {} exceeded limit {limit}",
            reader.hold_len()
        );
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    assert!(reader.inexact());
    assert_eq!(got, redact_bytes(&data, &secrets));
}

#[test]
fn drains_hold_before_returning_terminal_error() {
    let secrets = map_from(&[("API_KEY", "sk-live-0123456789abcdef")]);
    let reader_src = ErrorTailReader {
        chunks: vec![b"tail sk-live-01".to_vec()],
        idx: 0,
        err_kind: io::ErrorKind::Other,
        err_msg: "synthetic eio",
        err_sent: false,
    };
    let mut reader = RedactingReader::new(reader_src, Redactor::new(&secrets));
    let mut got = Vec::new();
    let mut buf = [0u8; 64];
    let terminal_err = loop {
        match reader.read(&mut buf) {
            Ok(0) => panic!("expected terminal error"),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) => break e,
        }
    };
    assert_eq!(got, b"tail sk-live-01");
    assert_eq!(terminal_err.to_string(), "synthetic eio");
}

#[test]
fn json_escape_backspace_and_formfeed() {
    let secret = "sec\x08\x0cret\n\t\"\\<&>";
    let secrets = map_from(&[("CTRL", secret)]);
    let json_html = r#"sec\b\fret\n\t\"\\\u003c\u0026\u003e"#;
    let json_no_html = r#"sec\b\fret\n\t\"\\<&>"#;

    for (name, encoded) in [("html", json_html), ("no-html", json_no_html)] {
        let payload = format!(r#"{{"v":"{encoded}"}}"#);
        let got = String::from_utf8(redact_bytes(payload.as_bytes(), &secrets)).unwrap();
        assert_eq!(got, r#"{"v":"[REDACTED:CTRL]"}"#, "whole failed for {name}");

        for split in 1..payload.len() {
            let chunks = vec![
                payload.as_bytes()[..split].to_vec(),
                payload.as_bytes()[split..].to_vec(),
            ];
            let mut reader =
                RedactingReader::new(ChunkReader::new(chunks), Redactor::new(&secrets));
            let mut streamed = Vec::new();
            reader.read_to_end(&mut streamed).unwrap();
            assert_eq!(
                String::from_utf8(streamed).unwrap(),
                r#"{"v":"[REDACTED:CTRL]"}"#,
                "stream failed for {name} at split {split}"
            );
        }
    }
}

#[test]
fn overlapping_secrets_prefer_longest_then_lex_matching_go() {
    type OverlapCase<'a> = (&'a [(&'a str, &'a str)], &'a [u8], &'a [u8]);
    let cases: &[OverlapCase<'_>] = &[
        (
            &[("SHORT", "xyzab"), ("LONG", "abcdefgh")],
            b"xyzabcdefgh",
            b"xyz[REDACTED:LONG]",
        ),
        (
            &[("S1", "12345"), ("S2", "45678901")],
            b"12345678901",
            b"123[REDACTED:S2]",
        ),
        (
            &[("A_ABC", "abcdef"), ("B_XYZ", "xyzabc")],
            b"xyzabcdef",
            b"xyz[REDACTED:A_ABC]",
        ),
    ];

    for (pairs, input, want) in cases {
        let secrets = map_from(pairs);
        let got = redact_bytes(input, &secrets);
        assert_eq!(
            got,
            *want,
            "whole input {:?}",
            String::from_utf8_lossy(input)
        );

        for split in 1..input.len() {
            let chunks = vec![input[..split].to_vec(), input[split..].to_vec()];
            let mut reader =
                RedactingReader::new(ChunkReader::new(chunks), Redactor::new(&secrets));
            let mut streamed = Vec::new();
            reader.read_to_end(&mut streamed).unwrap();
            assert_eq!(
                streamed,
                *want,
                "streamed {:?} at split {split}",
                String::from_utf8_lossy(input)
            );
        }
    }
}

#[test]
fn large_periodic_secrets_build_and_stream_without_quadratic_stall() {
    use std::time::Instant;

    for (name, secret) in [
        ("repeat_A_16400", "A".repeat(16_400)),
        (
            "repeat_chunk_513",
            "BigSecretChunk_0123456789abcdef_".repeat(513),
        ),
    ] {
        let t0 = Instant::now();
        let secrets = map_from(&[("BIG", &secret)]);
        let redactor = Redactor::new(&secrets);
        let t_build = t0.elapsed();

        // Stream 2.5x the secret in 4 KiB chunks so bounded_split is also exercised.
        let mut stream_data = Vec::with_capacity(secret.len() * 2 + 4096);
        stream_data.extend_from_slice(b"hdr:");
        stream_data.extend_from_slice(secret.as_bytes());
        stream_data.extend_from_slice(b":mid:");
        stream_data.extend_from_slice(secret.as_bytes());
        stream_data.extend_from_slice(b":end");

        let t1 = Instant::now();
        let direct = redactor.redact_slice(&stream_data);
        let t_direct = t1.elapsed();
        assert_eq!(direct, b"hdr:[REDACTED:BIG]:mid:[REDACTED:BIG]:end");

        let t2 = Instant::now();
        let chunks: Vec<Vec<u8>> = stream_data.chunks(4096).map(|c| c.to_vec()).collect();
        let mut reader = RedactingReader::new(ChunkReader::new(chunks), redactor);
        let mut streamed = Vec::new();
        reader.read_to_end(&mut streamed).unwrap();
        let t_stream1 = t2.elapsed();
        assert_eq!(streamed, direct);

        // Also test a long contiguous periodic run that triggers bounded_split.
        let t3 = Instant::now();
        let periodic_redactor = Redactor::new(&map_from(&[("P", &"A".repeat(16_400))]));
        let periodic_stream = vec![b'A'; 80_000];
        let p_chunks: Vec<Vec<u8>> = periodic_stream.chunks(4096).map(|c| c.to_vec()).collect();
        let mut p_reader = RedactingReader::new(ChunkReader::new(p_chunks), periodic_redactor);
        let mut p_out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = p_reader.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            p_out.extend_from_slice(&buf[..n]);
        }
        let t_stream2 = t3.elapsed();
        assert!(!p_out.is_empty());

        let elapsed = t0.elapsed();
        eprintln!(
            "{name}: build={t_build:?} direct={t_direct:?} stream1={t_stream1:?} stream2={t_stream2:?} total={elapsed:?}"
        );
        assert!(
            elapsed.as_secs_f64() < 2.0,
            "{name} took {elapsed:?}, expected fast linear execution"
        );
    }
}

#[test]
fn common_escapes_of_special_characters_are_redacted() {
    let value = r#"ab/cd+ef&gh"ij'kl=mn"#;
    let redactor = Redactor::new(&BTreeMap::from([("K".to_string(), value.to_string())]));
    for escaped in [
        r#"ab\/cd+ef&gh\"ij'kl=mn"#,
        "ab%2fcd%2bef%26gh%22ij%27kl%3dmn",
        "ab/cd+ef&amp;gh&quot;ij&#39;kl=mn",
    ] {
        let out = redactor.redact_slice(escaped.as_bytes());
        assert_eq!(String::from_utf8_lossy(&out), "[REDACTED:K]", "{escaped}");
    }
}
