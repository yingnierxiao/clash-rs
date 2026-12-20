use super::*;
use futures::{Stream, future::join_all};
use hickory_net::xfer::{DnsRequestSender, DnsResponseStream};
use hickory_proto::op::{DnsResponse, ResponseCode};
use std::{
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll},
};
use tokio::{net::UdpSocket, sync::Barrier};

struct TestSender {
    gate: Arc<Barrier>,
    result: Result<DnsResponse, NetError>,
    sent: Arc<AtomicUsize>,
}

impl Stream for TestSender {
    type Item = Result<(), NetError>;

    fn poll_next(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        Poll::Pending
    }
}

impl DnsRequestSender for TestSender {
    fn send_message(&mut self, _: DnsRequest) -> DnsResponseStream {
        self.sent.fetch_add(1, Ordering::Relaxed);
        let gate = self.gate.clone();
        let result = self.result.clone();
        Box::pin(async move {
            gate.wait().await;
            result
        })
        .into()
    }

    fn shutdown(&mut self) {}
    fn is_shutdown(&self) -> bool {
        false
    }
}

fn request() -> Message {
    let mut message = Message::query();
    message.add_query(hickory_proto::op::Query::query(
        hickory_proto::rr::Name::from_ascii("example.org.").unwrap(),
        RecordType::A,
    ));
    message
}

fn response(code: ResponseCode) -> DnsResponse {
    let mut message = request();
    message.metadata.message_type = hickory_proto::op::MessageType::Response;
    message.metadata.response_code = code;
    DnsResponse::from_message(message).unwrap()
}

async fn client_with_result(
    addr: net::SocketAddr,
    count: usize,
    result: Result<DnsResponse, NetError>,
) -> (DnsClient, Arc<AtomicUsize>) {
    let sent = Arc::new(AtomicUsize::new(0));
    let sender = TestSender {
        gate: Arc::new(Barrier::new(count)),
        result,
        sent: sent.clone(),
    };
    let (c, bg) = client::Client::<DnsRuntimeProvider>::from_sender(sender);
    let proxy = Arc::new(crate::proxy::direct::Handler::new("doh-test"));
    (
        DnsClient {
            inner: Arc::new(RwLock::new(Inner {
                c: Some(c),
                bg_handle: Some(tokio::spawn(bg)),
                generation: 10,
                network_generation: crate::app::net::network_generation(),
            })),
            rebuild_lock: Default::default(),
            stream_slots: None,
            // 用本机 UDP 服务观测重建次数；初始连接通过真实 Hickory 队列返回关闭错误。
            cfg: DnsConfig::Udp(addr, None, proxy.clone(), None),
            proxy,
            host: url::Host::Ipv4(net::Ipv4Addr::LOCALHOST),
            port: addr.port(),
            net: DNSNetMode::DoH,
            iface: None,
            default_iface: None,
            ecs: None,
            rule_dispatch: None,
        },
        sent,
    )
}

#[tokio::test]
async fn concurrent_unsent_queries_share_one_replacement() {
    const COUNT: usize = 16;
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let (client, sent) = client_with_result(
        addr,
        COUNT,
        Err(NetError::RequestNotSent(Arc::new(
            NetError::ConnectionClosed,
        ))),
    )
    .await;
    let responder = tokio::spawn(async move {
        let mut buf = [0; 2048];
        for _ in 0..COUNT {
            let (length, peer) = server.recv_from(&mut buf).await.unwrap();
            let mut message = Message::from_vec(&buf[..length]).unwrap();
            message.metadata.message_type = hickory_proto::op::MessageType::Response;
            server
                .send_to(&message.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    let request = request();
    let responses = join_all((0..COUNT).map(|_| client.exchange(&request))).await;
    assert!(responses.iter().all(Result::is_ok), "{responses:?}");
    assert_eq!(sent.load(Ordering::Relaxed), COUNT);
    // 只有一次失效及一次发布；任何迟到的旧错误都不能再次推进代际。
    assert_eq!(client.inner.read().await.generation, 12);
    tokio::time::timeout(Duration::from_secs(1), responder)
        .await
        .unwrap()
        .unwrap();
    client.reset().await;
}

#[tokio::test]
async fn non_close_errors_are_not_retried() {
    for error in [
        NetError::Timeout,
        NetError::Busy,
        NetError::ConnectionClosed,
        NetError::RequestNotSent(Arc::new(NetError::Timeout)),
        NetError::RequestNotSent(Arc::new(NetError::RustlsError(
            rustls::Error::General("invalid certificate".into()),
        ))),
        NetError::H2(Arc::new(hickory_net_h2_error())),
    ] {
        let (client, sent) =
            client_with_result("127.0.0.1:1".parse().unwrap(), 1, Err(error)).await;
        assert!(client.exchange(&request()).await.is_err());
        assert_eq!(sent.load(Ordering::Relaxed), 1);
        assert_eq!(client.inner.read().await.generation, 10);
        client.reset().await;
    }
}

fn hickory_net_h2_error() -> h2::Error {
    h2::Reason::NO_ERROR.into()
}

#[tokio::test]
async fn dns_failure_responses_are_returned_without_reconnecting() {
    for code in [ResponseCode::NXDomain, ResponseCode::ServFail] {
        let (client, sent) = client_with_result(
            "127.0.0.1:1".parse().unwrap(),
            1,
            Ok(response(code)),
        )
        .await;
        assert_eq!(
            client
                .exchange(&request())
                .await
                .unwrap()
                .metadata
                .response_code,
            code
        );
        assert_eq!(sent.load(Ordering::Relaxed), 1);
        assert_eq!(client.inner.read().await.generation, 10);
        client.reset().await;
    }
}

#[tokio::test]
async fn doh_deadline_includes_waiting_for_rebuild_lock() {
    let (client, sent) = client_with_result(
        "127.0.0.1:1".parse().unwrap(),
        1,
        Ok(response(ResponseCode::NoError)),
    )
    .await;
    client.reset().await;
    let _rebuild = client.rebuild_lock.lock().await;
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(7),
        client.exchange(&request()),
    )
    .await
    .expect("DoH query exceeded its total timeout while waiting for a connection");
    let detail = result.unwrap_err().to_string();
    assert!(detail.contains("timed out"), "{detail}");
    assert!(detail.contains("phase=connection"), "{detail}");
    assert!(detail.contains("outbound=doh-test"), "{detail}");
    assert!(started.elapsed() >= Duration::from_secs(5));
    assert_eq!(sent.load(Ordering::Relaxed), 0);
}
