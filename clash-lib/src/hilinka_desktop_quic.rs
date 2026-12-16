use quinn_proto::{TransportConfig, VarInt};

pub const STREAM_RECEIVE_BYTES: u32 = 8 * 1024 * 1024;
pub const CONNECTION_RECEIVE_BYTES: u32 = 20 * 1024 * 1024;

/// 对齐 Hysteria 的桌面接收预算，避免默认约 1.25 MB 的单流窗口限制高延迟下载。
/// 窗口只提供流控额度，不预分配整块内存；连接总额度限制并行流的实际缓存。
pub fn configure(transport: &mut TransportConfig) {
    transport
        .stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_BYTES))
        .receive_window(VarInt::from_u32(CONNECTION_RECEIVE_BYTES));
}
