use crate::error::ProviderError;

const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";

fn unhex(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

/// Percent-encodes `s`, escaping `%` and every character in `chars_to_encode`
/// as uppercase `%XX` UTF-8 byte sequences (exact port of `github.com/byteness/percent`).
#[must_use]
pub fn encode(s: &str, chars_to_encode: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut utf8_buf = [0u8; 4];
    for ch in s.chars() {
        if ch == '%' || chars_to_encode.contains(ch) {
            for &b in ch.encode_utf8(&mut utf8_buf).as_bytes() {
                out.push('%');
                out.push(UPPER_HEX[(b >> 4) as usize] as char);
                out.push(UPPER_HEX[(b & 0x0f) as usize] as char);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Decodes `%XX` sequences in `s`, leaving malformed `%` sequences literal
/// (matching `github.com/byteness/percent.Decode`) and verifying UTF-8.
pub fn decode(s: &str) -> Result<String, ProviderError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            out.push((unhex(bytes[i + 1]) << 4) | unhex(bytes[i + 2]));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|e| ProviderError::Backend(format!("invalid UTF-8 after percent decoding: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_slashes_percent_and_unicode() {
        assert_eq!(encode("OPENAI_API_KEY", "/"), "OPENAI_API_KEY");
        assert_eq!(encode("org/repo%token", "/"), "org%2Frepo%25token");
        assert_eq!(decode("org%2Frepo%25token").unwrap(), "org/repo%token");
        assert_eq!(decode("org%2frepo%25token").unwrap(), "org/repo%token");

        // Multi-byte UTF-8 character in chars_to_encode
        let enc = encode("a🔐b", "🔐");
        assert_eq!(enc, "a%F0%9F%94%90b");
        assert_eq!(decode(&enc).unwrap(), "a🔐b");

        // Literal malformed % sequences pass through unchanged
        assert_eq!(decode("abc%ZZ123%").unwrap(), "abc%ZZ123%");
    }
}
