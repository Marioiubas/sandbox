//! The L4 fast path: after admission and the SNI check, relay bytes both ways
//! without decryption (TLS termination arrives in M1).

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpliceStats {
    /// Sandbox → upstream.
    pub bytes_out: u64,
    /// Upstream → sandbox.
    pub bytes_in: u64,
}

/// Forward `prefix` (bytes already read from the client) upstream, then relay
/// until both sides are done, one breaks or `over` is. However it ends, the
/// bytes that went through are counted.
pub async fn splice<C, U>(
    client: &mut C,
    upstream: &mut U,
    prefix: &[u8],
    over: impl Future<Output = ()>,
) -> SpliceStats
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut upstream = Counted { inner: upstream, stats: SpliceStats::default() };
    let relay = async {
        upstream.write_all(prefix).await?;
        tokio::io::copy_bidirectional(client, &mut upstream).await
    };
    tokio::select! {
        _ = relay => {}
        _ = over => {}
    }
    upstream.stats
}

/// The upstream, and what went to and came from it.
struct Counted<'a, U> {
    inner: &'a mut U,
    stats: SpliceStats,
}

impl<U: AsyncRead + Unpin> AsyncRead for Counted<'_, U> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut *self.inner).poll_read(cx, buf))?;
        self.stats.bytes_in += (buf.filled().len() - before) as u64;
        Poll::Ready(Ok(()))
    }
}

impl<U: AsyncWrite + Unpin> AsyncWrite for Counted<'_, U> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let n = ready!(Pin::new(&mut *self.inner).poll_write(cx, buf))?;
        self.stats.bytes_out += n as u64;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    /// The server keeps its side open: what went through is known all the same.
    #[tokio::test]
    async fn bytes_are_counted_when_it_is_cut_off() {
        let (mut agent, mut client) = tokio::io::duplex(64);
        let (mut upstream, mut server) = tokio::io::duplex(64);
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let relay =
            tokio::spawn(
                async move { splice(&mut client, &mut upstream, b"hello", async { drop(stopped.await) }).await },
            );
        agent.write_all(b" you").await.unwrap();
        let mut b = [0; 9];
        server.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello you");
        server.write_all(b"yes").await.unwrap();
        agent.read_exact(&mut b[..3]).await.unwrap();
        drop(agent);
        stop.send(()).unwrap();
        assert_eq!(relay.await.unwrap(), SpliceStats { bytes_out: 9, bytes_in: 3 });
    }
}
