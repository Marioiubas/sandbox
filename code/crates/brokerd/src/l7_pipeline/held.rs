//! Request bodies held in memory while they are looked at (ADR-093). Each
//! has its own limit; what all of a session's requests hold together has one
//! too, or a session could fill the memory of the daemon that all sessions
//! share: with many large requests at once, or with bodies that never end.

use super::MAX_INSPECTED_BODY;
use audit::Reason;
use bytes::Bytes;
use http_body_util::BodyExt;
use l7::filter::BoxError;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The largest request once as it came and once decoded.
pub(super) const TOGETHER: usize = 2 * MAX_INSPECTED_BODY;

/// How much a session's requests hold now.
#[derive(Clone, Debug, Default)]
pub struct Held(Arc<AtomicUsize>);

/// One body's part of it, given back when the last copy of the body goes.
struct Share {
    of: Held,
    bytes: usize,
}

impl Share {
    /// Does not wait: two requests could then wait for each other for ever.
    fn grow(&mut self, by: usize) -> Result<(), Reason> {
        let fits = |now: usize| now.checked_add(by).filter(|n| *n <= TOGETHER);
        self.of.0.fetch_update(Ordering::SeqCst, Ordering::SeqCst, fits).map_err(|_| Reason::BodyTooLarge)?;
        self.bytes += by;
        Ok(())
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.of.0.fetch_sub(self.bytes, Ordering::SeqCst);
    }
}

struct Body {
    data: Vec<u8>,
    _share: Share,
}

impl AsRef<[u8]> for Body {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Held {
    fn share(&self) -> Share {
        Share { of: self.clone(), bytes: 0 }
    }

    /// Read a body to its end, if it is no larger than `max`.
    pub(super) async fn collect<B>(&self, mut body: B, max: usize) -> Result<Bytes, Reason>
    where
        B: http_body::Body<Data = Bytes> + Unpin,
        B::Error: Into<BoxError>,
    {
        let (mut data, mut share) = (Vec::new(), self.share());
        while let Some(frame) = body.frame().await {
            let Ok(part) = frame.map_err(|_| Reason::MalformedRequest)?.into_data() else { continue };
            if data.len() + part.len() > max {
                return Err(Reason::BodyTooLarge);
            }
            share.grow(part.len())?;
            data.extend_from_slice(&part);
        }
        Ok(Bytes::from_owner(Body { data, _share: share }))
    }

    /// The body `make` makes of one that was read before or is read now.
    pub(super) async fn made_from<B>(
        &self,
        read: Option<Bytes>,
        body: Option<B>,
        max: usize,
        make: impl FnOnce(&Bytes) -> Vec<u8>,
    ) -> Result<Bytes, Reason>
    where
        B: http_body::Body<Data = Bytes> + Unpin,
        B::Error: Into<BoxError>,
    {
        let raw = match (read, body) {
            (Some(b), _) => b,
            (None, Some(b)) => self.collect(b, max).await?,
            (None, None) => Bytes::new(),
        };
        self.made(raw.len(), || make(&raw))
    }

    /// A body made here of another with `about` bytes.
    fn made(&self, about: usize, make: impl FnOnce() -> Vec<u8>) -> Result<Bytes, Reason> {
        let mut share = self.share();
        share.grow(about)?;
        let data = make();
        share.grow(data.len().saturating_sub(about))?;
        Ok(Bytes::from_owner(Body { data, _share: share }))
    }

    /// Decode a request body for inspection (identity or gzip only).
    pub(super) fn decode(&self, headers: &http::HeaderMap, raw: &Bytes, max: usize) -> Result<Bytes, Reason> {
        match l7::filter::coding(headers) {
            Some(l7::filter::Coding::Identity) => Ok(raw.clone()),
            Some(l7::filter::Coding::Gzip) => {
                // Exactly one gzip member: a decoder that stops at the first
                // member would read less than a server that inflates them all
                // (a push's second member could carry unchecked ref updates).
                let (mut data, mut share) = (Vec::new(), self.share());
                let mut dec = flate2::bufread::GzDecoder::new(&raw[..]);
                let mut part = vec![0u8; 64 << 10];
                loop {
                    let n = dec.read(&mut part).map_err(|_| Reason::MalformedRequest)?;
                    if n == 0 {
                        break;
                    }
                    if data.len() + n > max {
                        return Err(Reason::BodyTooLarge);
                    }
                    share.grow(n)?;
                    data.extend_from_slice(&part[..n]);
                }
                if !dec.into_inner().is_empty() {
                    return Err(Reason::MalformedRequest);
                }
                Ok(Bytes::from_owner(Body { data, _share: share }))
            }
            _ => Err(Reason::UnsupportedEncoding),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;

    fn gzip(data: &[u8]) -> Bytes {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap().into()
    }

    #[tokio::test]
    async fn a_session_holds_so_much_and_no_more() {
        let held = Held::default();
        let part = Bytes::from(vec![b'a'; 64 << 20]);
        let mut all = Vec::new();
        while let Ok(b) = held.collect(Full::new(part.clone()), MAX_INSPECTED_BODY).await {
            all.push(b);
            assert!(all.len() <= 8, "no end to it");
        }
        assert_eq!(all.len(), TOGETHER / part.len());
        // Decoded ones count too, however small they came.
        let mut h = http::HeaderMap::new();
        h.insert("content-encoding", "gzip".parse().unwrap());
        let small = gzip(&vec![0u8; 1 << 20]);
        assert!(small.len() < 16 << 10);
        assert_eq!(held.decode(&h, &small, MAX_INSPECTED_BODY), Err(Reason::BodyTooLarge));
        // Another session has its own.
        assert_eq!(Held::default().decode(&h, &small, MAX_INSPECTED_BODY).unwrap().len(), 1 << 20);
        // What goes is given back, once its last copy goes.
        let copy = all[0].clone();
        all.clear();
        assert_eq!(held.0.load(Ordering::SeqCst), part.len());
        drop(copy);
        assert_eq!(held.0.load(Ordering::SeqCst), 0);
        // One made from another counts by itself, for as long as it lives.
        let made = held.made(4, || vec![0; 6]).unwrap();
        assert_eq!((made.len(), held.0.load(Ordering::SeqCst)), (6, 6));
        drop(made);
        assert_eq!(held.made(TOGETHER, || vec![0; TOGETHER + 1]).unwrap_err(), Reason::BodyTooLarge);
        // As is what a refused request had taken.
        assert_eq!(held.collect(Full::new(part.clone()), 1024).await, Err(Reason::BodyTooLarge));
        assert_eq!(held.decode(&h, &small, 1024), Err(Reason::BodyTooLarge));
        assert_eq!(held.0.load(Ordering::SeqCst), 0);
    }
}
