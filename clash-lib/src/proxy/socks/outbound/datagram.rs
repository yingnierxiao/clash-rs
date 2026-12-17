use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use futures::{Sink, SinkExt, Stream, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UdpSocket,
};
use tokio_util::udp::UdpFramed;
use tracing::{error, trace, warn};

use crate::{
    proxy::{AnyStream, datagram::UdpPacket, socks::inbound::Socks5UDPCodec},
    session::SocksAddr,
};

pub(crate) struct Socks5Datagram {
    control: AnyStream,
    remote: SocketAddr,
    inner: UdpFramed<Socks5UDPCodec>,
    closed: bool,
}

impl Socks5Datagram {
    pub(crate) fn new(
        socket: AnyStream,
        remote: SocketAddr,
        udp_socket: UdpSocket,
    ) -> Self {
        let framed = UdpFramed::new(udp_socket, Socks5UDPCodec);

        Self {
            control: socket,
            remote,
            inner: framed,
            closed: false,
        }
    }

    fn closed_error() -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, "SOCKS UDP association is closed")
    }
}

impl Drop for Socks5Datagram {
    fn drop(&mut self) {
        trace!("UDP relay to {} closed, closing socket", self.remote);
    }
}

impl Sink<UdpPacket> for Socks5Datagram {
    type Error = std::io::Error;

    fn poll_ready(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let pin = self.get_mut();
        if pin.closed {
            return Poll::Ready(Err(Self::closed_error()));
        }
        pin.inner.poll_ready_unpin(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: UdpPacket) -> Result<(), Self::Error> {
        if self.closed {
            return Err(Self::closed_error());
        }
        let remote = self.remote;
        trace!(
            "sending UDP packet to {}, item dst: {}",
            remote, item.dst_addr
        );
        let pin = self.get_mut();
        pin.inner
            .start_send_unpin(((item.data.into(), item.dst_addr), remote))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let pin = self.get_mut();
        if pin.closed {
            return Poll::Ready(Err(Self::closed_error()));
        }
        pin.inner.poll_flush_unpin(cx)
    }

    fn poll_close(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        let pin = self.get_mut();
        if pin.closed {
            return Poll::Ready(Ok(()));
        }
        std::task::ready!(pin.inner.poll_close_unpin(cx))?;
        let result = std::task::ready!(Pin::new(&mut pin.control).poll_shutdown(cx));
        pin.closed = true;
        Poll::Ready(result)
    }
}

impl Stream for Socks5Datagram {
    type Item = UdpPacket;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let pin = self.get_mut();
        if pin.closed {
            return Poll::Ready(None);
        }

        // RFC 1928：UDP 关联随 TCP 控制连接结束；同时注册唤醒，避免空闲时遗漏关闭。
        let mut byte = [0];
        let mut control_data = ReadBuf::new(&mut byte);
        match Pin::new(&mut pin.control).poll_read(cx, &mut control_data) {
            Poll::Pending => {}
            Poll::Ready(Ok(())) => {
                if control_data.filled().is_empty() {
                    trace!(remote = %pin.remote, "SOCKS UDP control connection closed");
                } else {
                    warn!(remote = %pin.remote, "unexpected data on SOCKS UDP control connection");
                }
                pin.closed = true;
                return Poll::Ready(None);
            }
            Poll::Ready(Err(error)) => {
                warn!(remote = %pin.remote, %error, kind = ?error.kind(),
                    raw_os_error = ?error.raw_os_error(), "SOCKS UDP control receive failed");
                pin.closed = true;
                return Poll::Ready(None);
            }
        }

        match std::task::ready!(pin.inner.poll_next_unpin(cx)) {
            Some(Ok(((src, data), dst))) => {
                trace!("received UDP packet from {} to {}", src, dst);
                Poll::Ready(Some(UdpPacket {
                    src_addr: src,
                    dst_addr: SocksAddr::Ip(dst),
                    data: data.into(),
                    inbound_user: None,
                }))
            }
            Some(Err(error)) => {
                // 保留原始套接字或解码错误，不能伪造空包继续使用已失效的关联。
                error!(remote = %pin.remote, %error, kind = ?error.kind(),
                    raw_os_error = ?error.raw_os_error(), "SOCKS UDP receive failed");
                pin.closed = true;
                Poll::Ready(None)
            }
            None => {
                pin.closed = true;
                Poll::Ready(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::AsyncWriteExt,
        net::{TcpListener, TcpStream},
        time::{Duration, timeout},
    };

    async fn association() -> (Socks5Datagram, TcpStream, UdpSocket) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (control, _) = listener.accept().await.unwrap();
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        (
            Socks5Datagram::new(
                Box::new(client),
                remote.local_addr().unwrap(),
                socket,
            ),
            control,
            remote,
        )
    }

    #[tokio::test]
    async fn closed_control_terminates_udp_association() {
        let (mut datagram, mut control, _remote) = association().await;
        let close = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            control.shutdown().await.unwrap();
        };
        let (packet, ()) =
            tokio::join!(timeout(Duration::from_secs(1), datagram.next()), close);
        assert!(
            packet
                .expect(
                    "closed SOCKS control must wake and terminate UDP association"
                )
                .is_none()
        );
        assert!(datagram.next().await.is_none());
        let error = datagram
            .send(UdpPacket {
                src_addr: SocksAddr::any_ipv4(),
                dst_addr: SocksAddr::Ip("1.1.1.1:53".parse().unwrap()),
                data: b"query".to_vec(),
                inbound_user: None,
            })
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn receive_failure_never_injects_empty_udp_packet() {
        let (mut datagram, _control, remote) = association().await;
        let local = datagram.inner.get_ref().local_addr().unwrap();
        remote
            .send_to(&[0, 0, 1, 1, 127, 0, 0, 1, 0, 53], local)
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_secs(1), datagram.next())
                .await
                .unwrap()
                .is_none(),
            "a decoder failure must not become a fabricated 0.0.0.0 UDP packet"
        );
    }

    #[tokio::test]
    async fn open_association_keeps_udp_payload_and_addresses() {
        let (mut datagram, _control, remote) = association().await;
        let local = datagram.inner.get_ref().local_addr().unwrap();
        let mut packet = vec![0, 0, 0, 1, 1, 1, 1, 1, 0, 53];
        packet.extend_from_slice(b"reply");
        remote.send_to(&packet, local).await.unwrap();
        let packet = timeout(Duration::from_secs(1), datagram.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet.data, b"reply");
        assert_eq!(
            packet.src_addr,
            SocksAddr::Ip("1.1.1.1:53".parse().unwrap())
        );

        datagram
            .send(UdpPacket {
                src_addr: SocksAddr::any_ipv4(),
                dst_addr: packet.src_addr,
                data: b"query".to_vec(),
                inbound_user: None,
            })
            .await
            .unwrap();
        let mut wire = [0; 32];
        let (length, sender) =
            timeout(Duration::from_secs(1), remote.recv_from(&mut wire))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(sender, local);
        assert_eq!(
            &wire[..length],
            &[0, 0, 0, 1, 1, 1, 1, 1, 0, 53, b'q', b'u', b'e', b'r', b'y']
        );
    }

    #[tokio::test]
    async fn closing_sink_ends_control_connection() {
        use tokio::io::AsyncReadExt;
        let (mut datagram, mut control, _remote) = association().await;
        datagram.close().await.unwrap();
        let mut byte = [0];
        assert_eq!(
            timeout(Duration::from_secs(1), control.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(datagram.next().await.is_none());
    }

    #[tokio::test]
    async fn unexpected_control_payload_terminates_association() {
        let (mut datagram, mut control, _remote) = association().await;
        control.write_all(b"invalid").await.unwrap();
        assert!(
            timeout(Duration::from_secs(1), datagram.next())
                .await
                .unwrap()
                .is_none()
        );
    }
}
