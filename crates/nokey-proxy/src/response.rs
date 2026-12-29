//! Checks credential-bearing responses before forwarding their headers and data.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{CONTENT_ENCODING, TRANSFER_ENCODING};
use http::{HeaderMap, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame, SizeHint};
use hyper::ext::ReasonPhrase;
use nokey_core::sensitive::{Zeroize, Zeroizing};

use crate::server::{BoxBody, BoxError};

const REFLECTED: &str = "upstream response contains an injected credential";
const ENCODED: &str = "cannot inspect an encoded upstream response to a credential-bearing request";

pub(super) fn guard(
    response: Response<BoxBody>,
    secrets: Vec<Zeroizing<String>>,
) -> Result<Response<BoxBody>, &'static str> {
    let patterns: Vec<_> = secrets
        .into_iter()
        .filter(|secret| !secret.is_empty())
        .map(Pattern::new)
        .collect();
    if patterns.is_empty() {
        return Ok(response);
    }

    let (parts, upstream) = response.into_parts();
    if parts.status == StatusCode::SWITCHING_PROTOCOLS {
        return Err("cannot inspect an upgraded upstream response to a credential-bearing request");
    }
    let encoded = |name, allowed: &str| {
        parts.headers.get_all(name).iter().any(|value| {
            value.to_str().map_or(true, |value| {
                value
                    .split(',')
                    .any(|coding| !coding.trim().eq_ignore_ascii_case(allowed))
            })
        })
    };
    if encoded(CONTENT_ENCODING, "identity") || encoded(TRANSFER_ENCODING, "chunked") {
        return Err(ENCODED);
    }
    let body = GuardedBody {
        upstream,
        patterns,
        pending: Zeroizing::new(Vec::new()),
        pending_start: 0,
        done: false,
    };
    if body.contains_header(&parts.headers)
        || parts
            .extensions
            .get::<ReasonPhrase>()
            .is_some_and(|reason| body.contains(reason.as_bytes()))
    {
        return Err(REFLECTED);
    }

    Ok(Response::from_parts(parts, body.boxed()))
}

// The prefix table lets the matcher carry only its state across frames.
// Each search is linear in the number of bytes scanned, even for overlapping prefixes.
struct Pattern {
    secret: Zeroizing<String>,
    prefixes: Vec<usize>,
    matched: usize,
}

impl Pattern {
    fn new(secret: Zeroizing<String>) -> Self {
        let mut pattern = Self {
            prefixes: vec![0; secret.len()],
            secret,
            matched: 0,
        };
        for index in 1..pattern.secret.len() {
            pattern.prefixes[index] = pattern.advance(
                pattern.prefixes[index - 1],
                pattern.secret.as_bytes()[index],
            );
        }
        pattern
    }

    fn advance(&self, mut matched: usize, byte: u8) -> usize {
        while matched > 0 && self.secret.as_bytes()[matched] != byte {
            matched = self.prefixes[matched - 1];
        }
        matched + usize::from(self.secret.as_bytes()[matched] == byte)
    }

    // None signals a full match. Otherwise return the length of the
    // longest credential prefix at the end of the bytes scanned so far.
    fn scan(&self, bytes: &[u8], mut matched: usize) -> Option<usize> {
        for &byte in bytes {
            matched = self.advance(matched, byte);
            if matched == self.secret.len() {
                return None;
            }
        }
        Some(matched)
    }
}

struct GuardedBody {
    upstream: BoxBody,
    patterns: Vec<Pattern>,
    pending: Zeroizing<Vec<u8>>,
    pending_start: usize,
    done: bool,
}

impl GuardedBody {
    fn contains(&self, bytes: &[u8]) -> bool {
        self.patterns
            .iter()
            .any(|pattern| pattern.scan(bytes, 0).is_none())
    }

    fn contains_header(&self, headers: &HeaderMap) -> bool {
        headers.iter().any(|(name, value)| {
            self.contains(name.as_str().as_bytes()) || self.contains(value.as_bytes())
        })
    }

    fn pending_len(&self) -> usize {
        self.pending.len() - self.pending_start
    }

    fn take_pending(&mut self, keep: usize) -> Bytes {
        let split = self.pending.len() - keep;
        let bytes = Bytes::copy_from_slice(&self.pending[self.pending_start..split]);
        self.pending[self.pending_start..split].zeroize();
        self.pending_start = split;

        // Compact only after consuming at least as much as we move.
        if split >= keep {
            self.pending.copy_within(split.., 0);
            self.pending[keep..].zeroize();
            self.pending.truncate(keep);
            self.pending_start = 0;
        }
        bytes
    }

    fn fail(&mut self, error: BoxError) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.pending.zeroize();
        self.pending_start = 0;
        self.done = true;
        Poll::Ready(Some(Err(error)))
    }
}

impl Body for GuardedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.done {
            return Poll::Ready(None);
        }

        loop {
            match std::task::ready!(Pin::new(&mut self.upstream).poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => {
                        let mut keep = 0;
                        for pattern in &mut self.patterns {
                            let Some(matched) = pattern.scan(&data, pattern.matched) else {
                                return self.fail(REFLECTED.into());
                            };
                            pattern.matched = matched;
                            keep = keep.max(matched);
                        }

                        if keep == 0 && self.pending_len() == 0 {
                            return Poll::Ready(Some(Ok(Frame::data(data))));
                        }
                        self.pending.extend_from_slice(&data);
                        if self.pending_len() > keep {
                            return Poll::Ready(Some(Ok(Frame::data(self.take_pending(keep)))));
                        }
                    }
                    Err(frame) => {
                        if frame
                            .trailers_ref()
                            .is_some_and(|trailers| self.contains_header(trailers))
                        {
                            return self.fail(REFLECTED.into());
                        }
                        // An HTTP trailer ends the body, so no next data frame can
                        // finish a partial match. Emit the pending data first.
                        if self.pending_len() > 0 {
                            let bytes = self.take_pending(0);
                            // A compliant HTTP body yields only EOF after trailers.
                            // Preserve the trailer across the data frame we emit now.
                            self.upstream = SingleFrame(Some(frame)).boxed();
                            return Poll::Ready(Some(Ok(Frame::data(bytes))));
                        }
                        return Poll::Ready(Some(Ok(frame)));
                    }
                },
                Some(Err(error)) => return self.fail(error),
                None => {
                    self.done = true;
                    if self.pending_len() == 0 {
                        return Poll::Ready(None);
                    }
                    return Poll::Ready(Some(Ok(Frame::data(self.take_pending(0)))));
                }
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = self.upstream.size_hint();
        let pending = self.pending_len() as u64;
        if self.done {
            return SizeHint::with_exact(0);
        }
        if let Some(upper) = hint.upper() {
            hint.set_upper(upper.saturating_add(pending));
        }
        hint.set_lower(hint.lower().saturating_add(pending));
        hint
    }

    fn is_end_stream(&self) -> bool {
        self.done || (self.pending_len() == 0 && self.upstream.is_end_stream())
    }
}

struct SingleFrame(Option<Frame<Bytes>>);

impl Body for SingleFrame {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        Poll::Ready(self.0.take().map(Ok))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;
    use crate::server::empty_body;

    struct Frames(VecDeque<Frame<Bytes>>);

    impl Body for Frames {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            Poll::Ready(self.0.pop_front().map(Ok))
        }
    }

    fn credentials() -> Vec<Zeroizing<String>> {
        vec![Zeroizing::new("ababa-key".to_owned())]
    }

    #[tokio::test]
    async fn keeps_reflected_credentials_out_of_streamed_data() {
        let body = Frames(VecDeque::from([
            Frame::data(Bytes::from_static(b"safe ababab")),
            Frame::data(Bytes::from_static(b"a-key")),
        ]));
        let mut response = guard(Response::new(body.boxed()), credentials()).unwrap();
        let body = response.body_mut();
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "safe ab"
        );
        assert_eq!(
            body.frame().await.unwrap().unwrap_err().to_string(),
            REFLECTED
        );
    }

    #[tokio::test]
    async fn preserves_safe_data_and_trailers_after_a_partial_match() {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-check", "pass".parse().unwrap());
        let body = Frames(VecDeque::from([
            Frame::data(Bytes::from_static(b"safe abab")),
            Frame::trailers(trailers.clone()),
        ]));
        let response = guard(Response::new(body.boxed()), credentials()).unwrap();
        let collected = response.into_body().collect().await.unwrap();
        assert_eq!(collected.trailers(), Some(&trailers));
        assert_eq!(collected.to_bytes(), "safe abab");
    }

    #[tokio::test]
    async fn blocks_reflected_credentials_in_trailers() {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-check", "ababa-key".parse().unwrap());
        let body = Frames(VecDeque::from([Frame::trailers(trailers)]));
        let response = guard(Response::new(body.boxed()), credentials()).unwrap();
        assert_eq!(
            response
                .into_body()
                .collect()
                .await
                .unwrap_err()
                .to_string(),
            REFLECTED
        );
    }

    #[test]
    fn blocks_reflected_response_headers_and_encoded_responses() {
        let response = Response::builder()
            .header("x-check", "ababa-key")
            .body(empty_body())
            .unwrap();
        assert_eq!(guard(response, credentials()).unwrap_err(), REFLECTED);

        let response = Response::builder()
            .header(CONTENT_ENCODING, "gzip")
            .body(empty_body())
            .unwrap();
        assert_eq!(guard(response, credentials()).unwrap_err(), ENCODED);
    }
}
