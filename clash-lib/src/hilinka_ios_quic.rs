use quinn_proto::{TransportConfig, VarInt};

pub const CONNECTION_RECEIVE_BYTES: u32 = 2 * 1024 * 1024;
pub const STREAM_RECEIVE_BYTES: u32 = 512 * 1024;
pub const CONNECTION_SEND_BYTES: u64 = 1024 * 1024;
pub const DATAGRAM_QUEUE_BYTES: usize = 256 * 1024;

/// iOS 扩展只有 50 MiB 配额，不能沿用无连接总量上限的桌面接收窗口。
/// 通过 QUIC 流控将背压传给节点，不关闭活跃连接，也不丢弃可靠流数据。
pub fn configure(transport: &mut TransportConfig) {
    transport
        .receive_window(VarInt::from_u32(CONNECTION_RECEIVE_BYTES))
        .stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_BYTES))
        .send_window(CONNECTION_SEND_BYTES)
        .datagram_receive_buffer_size(Some(DATAGRAM_QUEUE_BYTES))
        .datagram_send_buffer_size(DATAGRAM_QUEUE_BYTES);
}
