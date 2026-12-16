//! 分别创建两种地址族的出口，避免 macOS 的 IPV6_BOUND_IF 未约束映射后的 IPv4 流量。
#[cfg(not(target_os = "android"))]
use super::platform::must_bind_socket_on_interface;
use crate::app::net::{OutboundInterface, SocketMark};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, Ordering},
    task::{Context, Poll},
};
use tokio::{io::ReadBuf, net::UdpSocket};

pub struct DirectUdpSocket {
    v4: UdpSocket,
    v6: Option<UdpSocket>,
    prefer_v6: AtomicBool,
}

impl DirectUdpSocket {
    pub fn new(
        iface: Option<&OutboundInterface>,
        so_mark: Option<SocketMark>,
    ) -> io::Result<Self> {
        #[cfg(target_os = "android")]
        let _ = iface;

        // DIRECT UDP 每个会话只创建一个 socket，并绑定物理网卡的本地地址，
        // 避免 TUN 默认路由重新捕获直连流量。无 IPv6 出口时使用 IPv4 socket。
        #[cfg(target_os = "windows")]
        {
            let use_ipv6 = iface.is_none_or(|value| value.addr_v6.is_some());
            let address = if use_ipv6 {
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
            } else {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            };
            let family = if use_ipv6 {
                socket2::Domain::IPV6
            } else {
                socket2::Domain::IPV4
            };
            let socket = socket2::Socket::new(family, socket2::Type::DGRAM, None)?;
            crate::hilinka_platform::protect(&socket)?;
            crate::hilinka_platform::apply_socket_mark(so_mark, &socket)?;
            if use_ipv6 {
                socket.set_only_v6(false)?;
            }
            if let Some(iface) = iface {
                must_bind_socket_on_interface(&socket, iface, family)?;
            }
            let bind_address = match (use_ipv6, iface) {
                (true, Some(value)) => value
                    .addr_v6
                    .map(|address| SocketAddr::new(address.into(), 0))
                    .unwrap_or(address),
                (false, Some(value)) => value
                    .addr_v4
                    .map(|address| SocketAddr::new(address.into(), 0))
                    .unwrap_or(address),
                _ => address,
            };
            socket.bind(&bind_address.into())?;
            socket.set_broadcast(true)?;
            socket.set_nonblocking(true)?;
            return Ok(Self {
                v4: UdpSocket::from_std(socket.into())?,
                v6: None,
                prefer_v6: AtomicBool::new(false),
            });
        }

        #[cfg(not(target_os = "windows"))]
        {
            let make = |address: SocketAddr| -> io::Result<UdpSocket> {
                let family = socket2::Domain::for_address(address);
                let socket =
                    socket2::Socket::new(family, socket2::Type::DGRAM, None)?;
                crate::hilinka_platform::protect(&socket)?;
                if address.is_ipv6() {
                    socket.set_only_v6(true)?;
                }
                #[cfg(not(target_os = "android"))]
                if let Some(iface) = iface {
                    must_bind_socket_on_interface(&socket, iface, family)?;
                }
                crate::hilinka_platform::apply_socket_mark(so_mark, &socket)?;
                socket.bind(&address.into())?;
                socket.set_broadcast(true)?;
                socket.set_nonblocking(true)?;
                UdpSocket::from_std(socket.into())
            };
            let v4 = make((Ipv4Addr::UNSPECIFIED, 0).into())?;
            let v6 = match make((Ipv6Addr::UNSPECIFIED, 0).into()) {
                Ok(socket) => Some(socket),
                // 仅允许系统明确不支持 IPv6；绑定、权限和 protect 错误必须返回调用方。
                Err(error)
                    if matches!(error.raw_os_error(), Some(47 | 97 | 10047)) =>
                {
                    None
                }
                Err(error) => return Err(error),
            };
            Ok(Self {
                v4,
                v6,
                prefer_v6: AtomicBool::new(false),
            })
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.v6.as_ref().unwrap_or(&self.v4).local_addr()
    }

    pub fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        data: &[u8],
        destination: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        let single_dual_stack = self.v6.is_none()
            && self.v4.local_addr().is_ok_and(|address| address.is_ipv6());
        let destination = match destination {
            SocketAddr::V4(v4) if single_dual_stack => {
                SocketAddr::V6(std::net::SocketAddrV6::new(
                    v4.ip().to_ipv6_mapped(),
                    v4.port(),
                    0,
                    0,
                ))
            }
            SocketAddr::V6(v6)
                if !single_dual_stack && v6.ip().to_ipv4_mapped().is_some() =>
            {
                SocketAddr::from((v6.ip().to_ipv4_mapped().unwrap(), v6.port()))
            }
            value => value,
        };
        let socket = if single_dual_stack {
            &self.v4
        } else if destination.is_ipv4() {
            &self.v4
        } else {
            match &self.v6 {
                Some(socket) => socket,
                None if self.v4.local_addr().is_ok_and(|addr| addr.is_ipv6()) => {
                    &self.v4
                }
                None => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "IPv6 UDP is unavailable",
                    )));
                }
            }
        };
        socket.poll_send_to(cx, data, destination)
    }

    pub fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let prefer_v6 = self.prefer_v6.load(Ordering::Relaxed);
        let sockets = if prefer_v6 {
            [self.v6.as_ref(), Some(&self.v4)]
        } else {
            [Some(&self.v4), self.v6.as_ref()]
        };
        for socket in sockets.into_iter().flatten() {
            if let Poll::Ready(result) = socket.poll_recv_from(cx, buffer) {
                self.prefer_v6.store(!prefer_v6, Ordering::Relaxed);
                return Poll::Ready(result);
            }
        }
        Poll::Pending
    }

    #[cfg(test)]
    pub async fn send_to(
        &self,
        data: &[u8],
        destination: SocketAddr,
    ) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_send_to(cx, data, destination)).await
    }

    #[cfg(test)]
    pub async fn recv_from(
        &self,
        data: &mut [u8],
    ) -> io::Result<(usize, SocketAddr)> {
        let mut buffer = ReadBuf::new(data);
        let source =
            std::future::poll_fn(|cx| self.poll_recv_from(cx, &mut buffer)).await?;
        Ok((buffer.filled().len(), source))
    }
}

impl From<UdpSocket> for DirectUdpSocket {
    fn from(v4: UdpSocket) -> Self {
        Self {
            v4,
            v6: None,
            prefer_v6: AtomicBool::new(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn direct_udp_reuses_native_family_sockets_across_destinations() {
        let pair = DirectUdpSocket::new(None, None).unwrap();
        assert_ne!(pair.local_addr().unwrap().port(), 0);
        let v4a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v4b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut targets = vec![v4a, v4b];
        if pair.v6.is_some() || pair.v4.local_addr().unwrap().is_ipv6() {
            targets.push(UdpSocket::bind("[::1]:0").await.unwrap());
        }
        let mut v4_source = None;
        for target in &targets {
            let address = target.local_addr().unwrap();
            pair.send_to(b"request", address).await.unwrap();
            let mut buffer = [0; 64];
            let (length, source) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                target.recv_from(&mut buffer),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&buffer[..length], b"request");
            assert_eq!(source.is_ipv4(), address.is_ipv4());
            if source.is_ipv4() {
                if let Some(previous) = v4_source {
                    assert_eq!(previous, source);
                }
                v4_source = Some(source);
            }
            target.send_to(b"response", source).await.unwrap();
            let (length, reply) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                pair.recv_from(&mut buffer),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&buffer[..length], b"response");
            let reply = match reply {
                SocketAddr::V6(v6) => v6
                    .ip()
                    .to_ipv4_mapped()
                    .map(|ip| SocketAddr::from((ip, v6.port())))
                    .unwrap_or(reply),
                reply => reply,
            };
            assert_eq!(reply, address);
        }
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn windows_direct_udp_binds_to_selected_physical_interface() {
        let info = crate::app::net::InterfaceInfo {
            name: "test-physical".into(),
            index: 1,
            addr_v4: Some(Ipv4Addr::LOCALHOST),
            addr_v6: Some(Ipv6Addr::LOCALHOST),
            netmask_v4: None,
            broadcast_v4: None,
            netmask_v6: None,
            broadcast_v6: None,
            mac_addr: None,
        };
        let iface = OutboundInterface::Explicit(info.clone());
        let pair = DirectUdpSocket::new(Some(&iface), None).unwrap();
        let local = pair.v4.local_addr().unwrap();
        assert!(pair.v6.is_none());
        assert!(local.is_ipv6());
        assert_eq!(local.ip(), Ipv6Addr::LOCALHOST);
        assert_ne!(local.port(), 0);

        let ipv4_iface =
            OutboundInterface::Explicit(crate::app::net::InterfaceInfo {
                addr_v6: None,
                ..info
            });
        let pair = DirectUdpSocket::new(Some(&ipv4_iface), None).unwrap();
        let local = pair.local_addr().unwrap();
        assert_eq!(local.ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(local.port(), 0);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn direct_udp_binds_each_address_family_to_the_selected_interface() {
        use std::os::fd::AsRawFd;
        let index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
        assert_ne!(index, 0);
        let iface = OutboundInterface::Explicit(crate::app::net::InterfaceInfo {
            name: "lo0".into(),
            index,
            addr_v4: Some(Ipv4Addr::LOCALHOST),
            addr_v6: Some(Ipv6Addr::LOCALHOST),
            netmask_v4: None,
            broadcast_v4: None,
            netmask_v6: None,
            broadcast_v6: None,
            mac_addr: None,
        });
        let pair = DirectUdpSocket::new(Some(&iface), None).unwrap();
        for (socket, level, option) in [
            (&pair.v4, libc::IPPROTO_IP, libc::IP_BOUND_IF),
            (
                pair.v6.as_ref().unwrap(),
                libc::IPPROTO_IPV6,
                libc::IPV6_BOUND_IF,
            ),
        ] {
            let mut actual: libc::c_uint = 0;
            let mut size = std::mem::size_of_val(&actual) as libc::socklen_t;
            assert_eq!(
                unsafe {
                    libc::getsockopt(
                        socket.as_raw_fd(),
                        level,
                        option,
                        (&mut actual as *mut libc::c_uint).cast(),
                        &mut size,
                    )
                },
                0
            );
            assert_eq!(actual, index);
            assert_ne!(socket.local_addr().unwrap().port(), 0);
        }
    }
}
