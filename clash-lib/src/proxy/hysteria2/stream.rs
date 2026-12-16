//! A `quinn` bidirectional stream (`SendStream` + `RecvStream`) exposed as a
//! single `AsyncRead + AsyncWrite` object for the dispatcher. Shared by the
//! Hysteria2 outbound (client) and inbound (server) sides.

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct HystStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    /// Bytes read past the framed header that must be delivered before reading
    /// further from the QUIC stream.
    prefix: Bytes,
    stream_id: quinn::StreamId,
    bytes_sent: u64,
    bytes_received: u64,
    write_error_logged: bool,
    read_error_logged: bool,
}

impl HystStream {
    /// Delivers `prefix` (payload bytes read past the framed header) before
    /// reading further from the stream.
    pub fn with_prefix(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        prefix: Bytes,
    ) -> Self {
        let stream_id = send.id();
        Self {
            send,
            recv,
            prefix,
            stream_id,
            bytes_sent: 0,
            bytes_received: 0,
            write_error_logged: false,
            read_error_logged: false,
        }
    }
}

impl std::fmt::Debug for HystStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HystStream").finish()
    }
}

impl AsyncRead for HystStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let n = this.prefix.len().min(buf.remaining());
            buf.put_slice(&this.prefix[..n]);
            let _ = this.prefix.split_to(n);
            this.bytes_received += n as u64;
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut this.recv).poll_read(cx, buf);
        match &result {
            Poll::Ready(Ok(())) => {
                this.bytes_received += (buf.filled().len() - before) as u64;
            }
            Poll::Ready(Err(error)) if !this.read_error_logged => {
                this.read_error_logged = true;
                tracing::error!(
                    stream_id = ?this.stream_id,
                    direction = "remote_to_local",
                    phase = "read",
                    bytes_sent = this.bytes_sent,
                    bytes_received = this.bytes_received,
                    error = ?error,
                    "hysteria2 stream read failed"
                );
            }
            _ => {}
        }
        result
    }
}

impl AsyncWrite for HystStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.send).poll_write(cx, buf) {
            Poll::Ready(Ok(bytes)) => {
                this.bytes_sent += bytes as u64;
                Poll::Ready(Ok(bytes))
            }
            Poll::Ready(Err(error)) => {
                if !this.write_error_logged {
                    this.write_error_logged = true;
                    tracing::error!(
                        stream_id = ?this.stream_id,
                        direction = "local_to_remote",
                        phase = "write",
                        bytes_sent = this.bytes_sent,
                        bytes_received = this.bytes_received,
                        error = ?error,
                        "hysteria2 stream write failed"
                    );
                }
                Poll::Ready(Err(std::io::Error::other(error)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}

// QUIC-muxed stream, not a raw socket: inherits the `None` capability default.
impl crate::proxy::ProxyStream for HystStream {}
