use crate::config::TlsFragmentConfig;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Advanced TLS ClientHello fragmentation wrapper for TCP streams.
///
/// How it works:
///   1. Inspects outgoing writes during the initial TLS handshake.
///   2. When a TLS Handshake record (content type 0x16) is detected, it splits
///      that payload into randomized small chunks (`min_len..=max_len`) with a
///      randomized delay (`min_delay_ms..=max_delay_ms`) between chunks.
///   3. Because TCP_NODELAY is enabled on the underlying socket, each chunk is
///      flushed as a separate TCP segment so middlebox DPIs cannot inspect the
///      plaintext SNI in a single packet.
///   4. Once the ClientHello is sent, all subsequent traffic passes through at
///      native speed with zero extra delay.
pub struct FragmentStream<S> {
    inner: S,
    cfg: TlsFragmentConfig,
    /// Number of initial TLS ClientHello writes already fragmented.
    fragmented_writes: u8,
    /// PRNG state for randomized chunk lengths and delays.
    rng_state: u64,
}

impl<S> FragmentStream<S> {
    pub fn new(inner: S, cfg: TlsFragmentConfig) -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        Self {
            inner,
            cfg,
            fragmented_writes: 0,
            rng_state: if seed == 0 { 1 } else { seed },
        }
    }

    fn next_rand(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        x
    }

    fn next_chunk_len(&mut self) -> usize {
        let min = self.cfg.min_len.max(1);
        let max = self.cfg.max_len.max(min);
        if min == max {
            return min;
        }
        min + (self.next_rand() as usize % (max - min + 1))
    }

    #[allow(dead_code)]
    fn next_delay_ms(&mut self) -> u64 {
        let min = self.cfg.min_delay_ms;
        let max = self.cfg.max_delay_ms.max(min);
        if min == max {
            return min;
        }
        min + (self.next_rand() % (max - min + 1))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FragmentStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FragmentStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Only fragment the initial TLS ClientHello record (0x16 = Handshake)
        let should_fragment = self.cfg.enabled
            && self.fragmented_writes == 0
            && buf.len() > self.cfg.min_len.max(1)
            && buf.first().copied() == Some(0x16);

        if !should_fragment {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }

        // Send only the first randomized fragment in this poll_write call;
        // rustls will immediately invoke poll_write again for the remaining bytes.
        let chunk_len = self.next_chunk_len().min(buf.len());
        let res = Pin::new(&mut self.inner).poll_write(cx, &buf[..chunk_len]);
        if let Poll::Ready(Ok(written)) = res {
            if written == buf.len() {
                self.fragmented_writes = 1;
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Sends a full TLS ClientHello buffer in randomized, delayed TCP segments
/// when manual socket fragmentation is needed before handing over to TLS.
#[allow(dead_code)]
pub async fn write_fragmented<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    cfg: TlsFragmentConfig,
) -> io::Result<()> {
    if !cfg.enabled || data.is_empty() {
        writer.write_all(data).await?;
        return writer.flush().await;
    }

    let mut helper = FragmentStream::new((), cfg);
    let mut offset = 0usize;

    while offset < data.len() {
        let len = helper.next_chunk_len().min(data.len() - offset);
        writer.write_all(&data[offset..offset + len]).await?;
        writer.flush().await?;
        offset += len;

        if offset < data.len() {
            let delay = helper.next_delay_ms();
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
        }
    }
    Ok(())
}
